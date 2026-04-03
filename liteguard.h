// liteguard.h
#ifndef LITEGUARD_H
#define LITEGUARD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/inotify.h>

#define WATCH_DIR       "/home"
#define QUARANTINE_DIR  "/var/liteguard/quarantine"
#define LOG_FILE        "/var/log/liteguard.log"
#define SIG_DB          "/root/liteguard/signatures.txt"
#define CPU_THRESHOLD   80.0
#define MEM_THRESHOLD   500000   // in KB

void daemonize();
void handle_signal(int sig);
void log_event(const char *type, const char *detail);
void *file_monitor_thread(void *arg);
void *proc_monitor_thread(void *arg);
void scan_file(const char *filepath);
void quarantine_file(const char *filepath);

#endif
