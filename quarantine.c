// quarantine.c
#include "liteguard.h"
#include <libgen.h>

void quarantine_file(const char *filepath) {
    char dest[512];
    char *base = basename((char *)filepath);

    snprintf(dest, sizeof(dest), "%s/%s", QUARANTINE_DIR, base);

    chmod(filepath, 0000);           // strip all permissions
    rename(filepath, dest);          // move to quarantine

    char msg[512];
    snprintf(msg, sizeof(msg), "Quarantined: %s -> %s", filepath, dest);
    log_event("QUARANTINE", msg);
}
