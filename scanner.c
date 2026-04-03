// scanner.c
#include "liteguard.h"
#include <openssl/md5.h>

void compute_md5(const char *filepath, char *output) {
    unsigned char digest[MD5_DIGEST_LENGTH];
    unsigned char buf[4096];
    MD5_CTX ctx;
    MD5_Init(&ctx);

    FILE *f = fopen(filepath, "rb");
    if (!f) { strcpy(output, ""); return; }

    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        MD5_Update(&ctx, buf, n);
    fclose(f);

    MD5_Final(digest, &ctx);
    for (int i = 0; i < MD5_DIGEST_LENGTH; i++)
        sprintf(output + (i * 2), "%02x", digest[i]);
    output[32] = '\0';
}

void scan_file(const char *filepath) {
    char hash[33];
    compute_md5(filepath, hash);
    if (strlen(hash) == 0) return;

    FILE *db = fopen(SIG_DB, "r");
    if (!db) return;

    char known[33];
    while (fscanf(db, "%32s", known) == 1) {
        if (strcmp(hash, known) == 0) {
            char msg[512];
            snprintf(msg, sizeof(msg), "THREAT DETECTED: %s [%s]", filepath, hash);
            log_event("THREAT", msg);
            quarantine_file(filepath);
            fclose(db);
            return;
        }
    }
    fclose(db);
}
