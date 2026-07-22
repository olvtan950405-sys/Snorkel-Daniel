/* Canonical JSON emitter.
 *
 * Keys are emitted already in ascending code-point order (components, installed,
 * ok, reason, signer, version), with compact separators and one trailing newline,
 * so the same verdict always serializes to the same bytes. */

#include <stdio.h>
#include "fwverify.h"

static void put_json_string(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout); break;
            case '\f': fputs("\\f", stdout); break;
            case '\n': fputs("\\n", stdout); break;
            case '\r': fputs("\\r", stdout); break;
            case '\t': fputs("\\t", stdout); break;
            default:
                if (c < 0x20) printf("\\u%04x", c);
                else putchar(c);
        }
    }
    putchar('"');
}

void emit_response(int ok, const char *reason, const char *installed,
                   const char *signer, const char *version,
                   CompStatus *comps, int ncomp) {
    fputs("{\"components\":[", stdout);
    for (int i = 0; i < ncomp; i++) {
        if (i) putchar(',');
        fputs("{\"name\":", stdout);
        put_json_string(comps[i].name);
        fputs(",\"status\":", stdout);
        put_json_string(comps[i].status);
        putchar('}');
    }
    fputs("],\"installed\":", stdout);
    put_json_string(installed);
    fputs(",\"ok\":", stdout);
    fputs(ok ? "true" : "false", stdout);
    fputs(",\"reason\":", stdout);
    put_json_string(reason);
    fputs(",\"signer\":", stdout);
    put_json_string(signer);
    fputs(",\"version\":", stdout);
    put_json_string(version);
    fputs("}\n", stdout);
}
