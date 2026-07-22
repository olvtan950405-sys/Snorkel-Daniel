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

/* Lower-case hex SHA-256 of the file at path into hex. Returns 0 on success, -1
 * when the file cannot be hashed. */
int sha256_file(const char *path, char *hex, size_t hexcap) {
    char cmd[MAX_PATH_LEN + 64];
    snprintf(cmd, sizeof cmd, "sha256sum %s 2>/dev/null", path);
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    char out[256];
    char *got = fgets(out, sizeof out, p);
    int rc = pclose(p);
    if (!got || rc != 0) return -1;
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
