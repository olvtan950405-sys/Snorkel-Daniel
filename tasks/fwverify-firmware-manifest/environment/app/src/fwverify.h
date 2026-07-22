#ifndef FWVERIFY_H
#define FWVERIFY_H

#include <stddef.h>

#define MAX_COMPONENTS 64
#define MAX_NAME 512
#define MAX_PATH_LEN 4096
#define MAX_VER 64
#define HEX_LEN 72
#define SIG_LEN 1024

typedef struct {
    char name[MAX_NAME];
    char file[MAX_PATH_LEN];
    char oid[HEX_LEN];
    long size;
} Component;

typedef struct {
    char version[MAX_VER];
    char min_from[MAX_VER];
    char signer[MAX_NAME];
    char sig_b64[SIG_LEN];
    char *payload;      /* malloc'd; the signed byte range */
    size_t payload_len;
    Component comps[MAX_COMPONENTS];
    int ncomp;
} Manifest;

typedef struct {
    const char *name;
    const char *status;
} CompStatus;

/* semver.c */
int semver_cmp(const char *a, const char *b);

/* manifest.c */
int is_version(const char *s);
int manifest_parse(const char *text, Manifest *m);

/* runcmd.c */
int run_capture(char *const argv[], char *out, size_t outcap);
int sha256_file(const char *path, char *hex, size_t hexcap);
int verify_sig(const char *pubkey_path, const char *payload, size_t payload_len,
               const char *sig_b64);

/* jsonout.c */
void emit_response(int ok, const char *reason, const char *installed,
                   const char *signer, const char *version,
                   CompStatus *comps, int ncomp);

#endif
