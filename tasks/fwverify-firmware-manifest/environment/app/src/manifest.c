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

    /* Reconstruct the signed payload from the manifest lines. */
    size_t total = 0;
    for (int i = 0; i < n; i++) total += strlen(lines[i]) + 1;
    m->payload = malloc(total + 1);
    size_t off = 0;
    for (int i = 0; i < n; i++) {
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
