#include "liteguard.h"

static volatile int running = 1;

void handle_signal(int sig) {
    log_event("INFO", "LiteGuard shutting down...");
    running = 0;
    exit(0);
}

void daemonize() {
    pid_t pid = fork();
    if (pid < 0) exit(EXIT_FAILURE);
    if (pid > 0) exit(EXIT_SUCCESS);   // parent exits

    if (setsid() < 0) exit(EXIT_FAILURE);

    signal(SIGCHLD, SIG_IGN);
    signal(SIGHUP, SIG_IGN);

    pid = fork();
    if (pid < 0) exit(EXIT_FAILURE);
    if (pid > 0) exit(EXIT_SUCCESS);

    umask(0);
    chdir("/");

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
}

int main() {
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    daemonize();
    log_event("INFO", "LiteGuard started.");

    pthread_t file_tid, proc_tid;
    pthread_create(&file_tid, NULL, file_monitor_thread, NULL);
    pthread_create(&proc_tid, NULL, proc_monitor_thread, NULL);

    pthread_join(file_tid, NULL);
    pthread_join(proc_tid, NULL);

    return 0;
}
