// proc_monitor.c
#include "liteguard.h"

void check_process(int pid) {
    char path[64], line[256], msg[256];
    long vmrss = 0;

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return;

    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line, "VmRSS: %ld", &vmrss);
            break;
        }
    }
    fclose(f);

    if (vmrss > MEM_THRESHOLD) {
        snprintf(msg, sizeof(msg), "High memory usage: PID %d using %ld KB", pid, vmrss);
        log_event("WARNING", msg);
    }
}

void *proc_monitor_thread(void *arg) {
    log_event("INFO", "Process monitor started.");
    while (1) {
        DIR *proc_dir = opendir("/proc");
        if (!proc_dir) { sleep(5); continue; }

        struct dirent *entry;
        while ((entry = readdir(proc_dir)) != NULL) {
            if (!isdigit(entry->d_name[0])) continue;
            check_process(atoi(entry->d_name));
        }
        closedir(proc_dir);
        sleep(5);
    }
    return NULL;
}
