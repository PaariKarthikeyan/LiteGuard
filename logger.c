// logger.c
#include "liteguard.h"
#include <time.h>

void log_event(const char *type, const char *detail) {
    FILE *log = fopen(LOG_FILE, "a");
    if (!log) return;

    time_t now = time(NULL);
    char *ts = ctime(&now);
    ts[strlen(ts)-1] = '\0';  // remove newline

    fprintf(log, "[%s] [%s] %s\n", ts, type, detail);
    fclose(log);
}
