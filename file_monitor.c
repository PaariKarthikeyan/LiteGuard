// file_monitor.c
#include "liteguard.h"

#define EVENT_SIZE  (sizeof(struct inotify_event))
#define BUF_LEN     (1024 * (EVENT_SIZE + 16))

void *file_monitor_thread(void *arg) {
    int fd = inotify_init();
    if (fd < 0) { log_event("ERROR", "inotify_init failed"); return NULL; }

    int wd = inotify_add_watch(fd, WATCH_DIR, IN_CREATE | IN_MODIFY);
    if (wd < 0) { log_event("ERROR", "inotify_add_watch failed"); return NULL; }

    log_event("INFO", "File monitor started on /home");
    char buf[BUF_LEN];

    while (1) {
        int length = read(fd, buf, BUF_LEN);
        if (length < 0) break;

        int i = 0;
        while (i < length) {
            struct inotify_event *event = (struct inotify_event *)&buf[i];
            if (event->len && !(event->mask & IN_ISDIR)) {
                char filepath[512];
                snprintf(filepath, sizeof(filepath), "%s/%s", WATCH_DIR, event->name);
                log_event("SCAN", filepath);
                scan_file(filepath);
            }
            i += EVENT_SIZE + event->len;
        }
    }

    inotify_rm_watch(fd, wd);
    close(fd);
    return NULL;
}
