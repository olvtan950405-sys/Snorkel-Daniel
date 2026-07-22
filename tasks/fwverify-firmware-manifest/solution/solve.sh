#!/usr/bin/env bash
set -euo pipefail

# Repairs the four modules the conflicted rebase left broken:
#   - semver.c   : compare versions numerically field by field, not lexically.
#   - runcmd.c   : hash component files with an argv exec (no shell), closing the
#                  command-injection hole in sha256_file.
#   - manifest.c : sign/verify over the lines *before* the signature line.
#   - main.c     : resolve the merge conflict into the contract's gate order and
#                  add the component and version stages with correct field output.
# jsonout.c and fwverify.h are already correct.

cd "${APP_DIR:-/app}"

cat > src/semver.c <<'EOF_semver'
/* Version comparison for MAJOR.MINOR.PATCH strings. */

#include <stdio.h>
#include "fwverify.h"

static void parse3(const char *s, long *a, long *b, long *c) {
    *a = *b = *c = 0;
    sscanf(s, "%ld.%ld.%ld", a, b, c);
}

/* Returns <0, 0, or >0 as a is ordered before, equal to, or after b, comparing
 * MAJOR, then MINOR, then PATCH as integers. */
int semver_cmp(const char *a, const char *b) {
    long a1, a2, a3, b1, b2, b3;
    parse3(a, &a1, &a2, &a3);
    parse3(b, &b1, &b2, &b3);
    if (a1 != b1) return a1 < b1 ? -1 : 1;
    if (a2 != b2) return a2 < b2 ? -1 : 1;
    if (a3 != b3) return a3 < b3 ? -1 : 1;
    return 0;
}
EOF_semver

cat > src/runcmd.c <<'EOF_runcmd'
/* Drives external tools (sha256sum, openssl) and captures their output. */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include "fwverify.h"

/* Run argv (NULL-terminated) with no shell, capturing up to outcap-1 bytes of
 * stdout into out (NUL-terminated). Returns the child's exit status, or -1 on a
 * spawn failure. */
int run_capture(char *const argv[], char *out, size_t outcap) {
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) dup2(devnull, STDERR_FILENO);
        close(fds[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(fds[1]);
    size_t total = 0;
    char buf[4096];
    ssize_t n;
    while ((n = read(fds[0], buf, sizeof buf)) > 0) {
        if (out && outcap > 1) {
            size_t room = (outcap - 1) - total;
            size_t take = ((size_t)n < room) ? (size_t)n : room;
            memcpy(out + total, buf, take);
            total += take;
        }
    }
    if (out && outcap > 0) out[total] = '\0';
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

/* Lower-case hex SHA-256 of the file at path into hex. The path is passed as a
 * single argv element, so a name carrying shell metacharacters is never
 * interpreted. Returns 0 on success, -1 when the file cannot be hashed. */
int sha256_file(const char *path, char *hex, size_t hexcap) {
    char *argv[] = {"sha256sum", (char *)path, NULL};
    char out[256];
    int rc = run_capture(argv, out, sizeof out);
    if (rc != 0) return -1;
    size_t i = 0;
    while (out[i] && ((out[i] >= '0' && out[i] <= '9') || (out[i] >= 'a' && out[i] <= 'f'))) i++;
    if (i == 0 || i >= hexcap) return -1;
    memcpy(hex, out, i);
    hex[i] = '\0';
    return 0;
}

/* Verify a base64 Ed25519 signature over payload with the PEM public key at
 * pubkey_path. Returns 1 when valid, 0 otherwise. */
int verify_sig(const char *pubkey_path, const char *payload, size_t payload_len,
               const char *sig_b64) {
    char paytmp[] = "/tmp/fwpayXXXXXX";
    char b64tmp[] = "/tmp/fwb64XXXXXX";
    char sigtmp[] = "/tmp/fwsigXXXXXX";
    int pf = mkstemp(paytmp), bf = mkstemp(b64tmp), sf = mkstemp(sigtmp);
    if (pf < 0 || bf < 0 || sf < 0) {
        if (pf >= 0) close(pf);
        if (bf >= 0) close(bf);
        if (sf >= 0) close(sf);
        return 0;
    }
    if (write(pf, payload, payload_len) < 0) { /* best effort */ }
    if (write(bf, sig_b64, strlen(sig_b64)) < 0) { /* best effort */ }
    close(pf);
    close(bf);
    close(sf);

    char *dec[] = {"openssl", "base64", "-d", "-A", "-in", b64tmp, "-out", sigtmp, NULL};
    char scratch[64];
    run_capture(dec, scratch, sizeof scratch);

    char *ver[] = {"openssl", "pkeyutl", "-verify", "-pubin", "-inkey", (char *)pubkey_path,
                   "-rawin", "-in", paytmp, "-sigfile", sigtmp, NULL};
    int rc = run_capture(ver, scratch, sizeof scratch);

    unlink(paytmp);
    unlink(b64tmp);
    unlink(sigtmp);
    return rc == 0 ? 1 : 0;
}
EOF_runcmd

cat > src/manifest.c <<'EOF_manifest'
/* Manifest parsing and signed-payload reconstruction. */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fwverify.h"

int is_version(const char *s) {
    int parts = 0;
    const char *p = s;
    for (;;) {
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') p++;
        parts++;
        if (*p == '.') { p++; continue; }
        break;
    }
    return parts == 3 && *p == '\0';
}

static int is_hex(const char *s) {
    if (!*s) return 0;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static int split_lines(const char *text, char ***out) {
    size_t cap = 64;
    int n = 0;
    char **lines = malloc(cap * sizeof(char *));
    const char *p = text;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char *ln = malloc(len + 1);
        memcpy(ln, p, len);
        ln[len] = '\0';
        if ((size_t)n == cap) { cap *= 2; lines = realloc(lines, cap * sizeof(char *)); }
        lines[n++] = ln;
        if (!nl) break;
        p = nl + 1;
        if (*p == '\0') break;
    }
    while (n > 0 && lines[n - 1][0] == '\0') { free(lines[n - 1]); n--; }
    *out = lines;
    return n;
}

static void free_lines(char **lines, int n) {
    for (int i = 0; i < n; i++) free(lines[i]);
    free(lines);
}

static int split_kv(const char *line, char *key, size_t kcap, const char **rest) {
    size_t i = 0;
    while (line[i] && line[i] != ' ' && line[i] != '\t') i++;
    if (i == 0 || line[i] == '\0') return -1;
    if (i >= kcap) return -1;
    memcpy(key, line, i);
    key[i] = '\0';
    size_t j = i;
    while (line[j] == ' ' || line[j] == '\t') j++;
    *rest = line + j;
    return 0;
}

int manifest_parse(const char *text, Manifest *m) {
    memset(m, 0, sizeof *m);
    char **lines;
    int n = split_lines(text, &lines);
    if (n < 1) { free_lines(lines, n); return -1; }

    const char *last = lines[n - 1];
    if (strncmp(last, "signature ", 10) != 0) { free_lines(lines, n); return -1; }
    const char *sig = last + 10;
    if (sig[0] == '\0' || strchr(sig, ' ')) { free_lines(lines, n); return -1; }
    snprintf(m->sig_b64, sizeof m->sig_b64, "%s", sig);

    /* The signed payload is every line before the signature line. */
    size_t total = 0;
    for (int i = 0; i < n - 1; i++) total += strlen(lines[i]) + 1;
    m->payload = malloc(total + 1);
    size_t off = 0;
    for (int i = 0; i < n - 1; i++) {
        size_t l = strlen(lines[i]);
        memcpy(m->payload + off, lines[i], l);
        off += l;
        m->payload[off++] = '\n';
    }
    m->payload[off] = '\0';
    m->payload_len = off;

    int have_version = 0, have_min = 0, have_signer = 0;
    for (int i = 0; i < n - 1; i++) {
        const char *line = lines[i];
        if (line[0] == '\0' || line[0] == '#') continue;
        char key[64];
        const char *rest;
        if (split_kv(line, key, sizeof key, &rest) != 0) goto bad;
        if (strcmp(key, "version") == 0) {
            if (!is_version(rest)) goto bad;
            snprintf(m->version, sizeof m->version, "%s", rest);
            have_version = 1;
        } else if (strcmp(key, "min_from") == 0) {
            if (!is_version(rest)) goto bad;
            snprintf(m->min_from, sizeof m->min_from, "%s", rest);
            have_min = 1;
        } else if (strcmp(key, "component") == 0) {
            if (m->ncomp >= MAX_COMPONENTS) goto bad;
            char name[MAX_NAME], file[MAX_PATH_LEN], oid[HEX_LEN];
            long size;
            if (sscanf(rest, "%511s %4095s sha256:%71s %ld", name, file, oid, &size) != 4) goto bad;
            if (!is_hex(oid)) goto bad;
            Component *c = &m->comps[m->ncomp++];
            snprintf(c->name, sizeof c->name, "%s", name);
            snprintf(c->file, sizeof c->file, "%s", file);
            snprintf(c->oid, sizeof c->oid, "%s", oid);
            c->size = size;
        } else if (strcmp(key, "signer") == 0) {
            snprintf(m->signer, sizeof m->signer, "%s", rest);
            have_signer = 1;
        } else {
            goto bad;
        }
    }
    free_lines(lines, n);
    if (!have_version || !have_min || !have_signer) {
        free(m->payload);
        m->payload = NULL;
        return -1;
    }
    return 0;
bad:
    free_lines(lines, n);
    free(m->payload);
    m->payload = NULL;
    return -1;
}
EOF_manifest

cat > src/main.c <<'EOF_main'
/* fwverify — firmware update verification gate.
 *
 * Reads the bundle manifest, checks the maintainer signature, rejects unresolved
 * merge markers, verifies every component image, and enforces the rollback/floor
 * version policy, then prints the canonical verdict. See
 * /app/docs/verify-contract.md for the gate order and the response schema. */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include "fwverify.h"

static char *read_file(const char *path, size_t *lenout) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)sz + 1);
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    if (lenout) *lenout = rd;
    return buf;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static long file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long)st.st_size;
}

static void read_installed(const char *state, char *out, size_t cap) {
    snprintf(out, cap, "0.0.0");
    char *txt = read_file(state, NULL);
    if (!txt) return;
    char *save;
    char *line = strtok_r(txt, "\n", &save);
    while (line) {
        if (strncmp(line, "installed ", 10) == 0) {
            const char *v = line + 10;
            if (is_version(v)) snprintf(out, cap, "%s", v);
            break;
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(txt);
}

static int has_conflict_text(const char *txt) {
    const char *p = txt;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if ((len >= 7 && strncmp(p, "<<<<<<<", 7) == 0) ||
            (len >= 7 && strncmp(p, ">>>>>>>", 7) == 0) ||
            (len >= 7 && strncmp(p, "|||||||", 7) == 0) ||
            (len == 7 && strncmp(p, "=======", 7) == 0)) {
            return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int scan_conflicts(const char *bundle) {
    char *argv[] = {"find", (char *)bundle, "-type", "f", NULL};
    char out[65536];
    if (run_capture(argv, out, sizeof out) != 0) return 0;
    char *save;
    char *line = strtok_r(out, "\n", &save);
    while (line) {
        char *txt = read_file(line, NULL);
        if (txt) {
            if (has_conflict_text(txt)) { free(txt); return 1; }
            free(txt);
        }
        line = strtok_r(NULL, "\n", &save);
    }
    return 0;
}

static const char *check_component(const char *bundle, const Component *c) {
    char full[MAX_PATH_LEN * 2];
    snprintf(full, sizeof full, "%s/%s", bundle, c->file);
    char hex[HEX_LEN];
    if (sha256_file(full, hex, sizeof hex) != 0) return "missing";
    long sz = file_size(full);
    if (sz != c->size) return "size_mismatch";
    if (strcasecmp(hex, c->oid) != 0) return "sha_mismatch";
    return "ok";
}

static int cmp_by_name(const void *a, const void *b) {
    const CompStatus *x = a;
    const CompStatus *y = b;
    return strcmp(x->name, y->name);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: fwverify <bundle-dir>\n");
        return 2;
    }
    const char *bundle = argv[1];
    const char *maint = getenv("MAINTAINERS_DIR");
    if (!maint) maint = "/app/data/maintainers";
    const char *state = getenv("DEVICE_STATE");
    if (!state) state = "/app/data/device-state";

    char installed[MAX_VER];
    read_installed(state, installed, sizeof installed);

    char mpath[MAX_PATH_LEN * 2];
    snprintf(mpath, sizeof mpath, "%s/manifest", bundle);
    if (!file_exists(mpath)) {
        emit_response(0, "manifest_missing", installed, "", "", NULL, 0);
        return 0;
    }
    char *mtext = read_file(mpath, NULL);
    if (!mtext) {
        emit_response(0, "manifest_missing", installed, "", "", NULL, 0);
        return 0;
    }
    Manifest m;
    if (manifest_parse(mtext, &m) != 0) {
        emit_response(0, "malformed_manifest", installed, "", "", NULL, 0);
        return 0;
    }

    char pub[MAX_PATH_LEN * 2];
    snprintf(pub, sizeof pub, "%s/%s.pub", maint, m.signer);
    if (!verify_sig(pub, m.payload, m.payload_len, m.sig_b64)) {
        emit_response(0, "signature_invalid", installed, m.signer, m.version, NULL, 0);
        return 0;
    }
    if (scan_conflicts(bundle)) {
        emit_response(0, "conflict_markers", installed, m.signer, m.version, NULL, 0);
        return 0;
    }

    CompStatus cs[MAX_COMPONENTS];
    int bad = 0;
    for (int i = 0; i < m.ncomp; i++) {
        cs[i].name = m.comps[i].name;
        cs[i].status = check_component(bundle, &m.comps[i]);
        if (strcmp(cs[i].status, "ok") != 0) bad = 1;
    }
    qsort(cs, m.ncomp, sizeof(CompStatus), cmp_by_name);
    if (bad) {
        emit_response(0, "component_mismatch", installed, m.signer, m.version, cs, m.ncomp);
        return 0;
    }

    int newer = semver_cmp(m.version, installed) > 0;
    int floor_ok = semver_cmp(installed, m.min_from) >= 0;
    if (!(newer && floor_ok)) {
        emit_response(0, "version_rejected", installed, m.signer, m.version, cs, m.ncomp);
        return 0;
    }

    emit_response(1, "verified", installed, m.signer, m.version, cs, m.ncomp);
    return 0;
}
EOF_main

# Rebuild so /app/bin/fwverify reflects the repaired sources.
make -C "${APP_DIR:-/app}"
