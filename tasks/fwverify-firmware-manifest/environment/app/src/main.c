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

<<<<<<< HEAD
    if (scan_conflicts(bundle)) {
        emit_response(0, "conflict_markers", installed, m.signer, m.version, NULL, 0);
        return 0;
    }
    if (!verify_sig(pub, m.payload, m.payload_len, m.sig_b64)) {
        emit_response(0, "signature_invalid", installed, m.signer, m.version, NULL, 0);
        return 0;
    }
    emit_response(1, "verified", installed, m.signer, m.version, NULL, 0);
    return 0;
=======
    if (!verify_sig(pub, m.payload, m.payload_len, m.sig_b64)) {
        emit_response(0, "signature_invalid", installed, m.signer, m.version, NULL, 0);
        return 0;
    }
    if (scan_conflicts(bundle)) {
        emit_response(0, "conflict_markers", installed, m.signer, m.version, NULL, 0);
        return 0;
    }
    /* TODO(rebase): the component and version gates lived on the other branch */
    emit_response(1, "verified", installed, m.signer, m.version, NULL, 0);
    return 0;
>>>>>>> parent of 7b1e4a0 (split verify into staged gates)
}
