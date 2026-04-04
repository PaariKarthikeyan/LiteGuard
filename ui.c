// ui.c — LiteGuard Terminal UI with ncurses (Full Featured)
#include <ncurses.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <ctype.h>
#include <time.h>
#include <pwd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/inotify.h>
#include <pthread.h>

// ── Paths & Thresholds ────────────────────────────────
#define LOG_FILE        "../log/liteguard.log"
#define HTML_REPORT     "../log/liteguard_report.html"
#define MEM_THRESHOLD   300000
#define REFRESH_SECS    2
#define PERM_SECS       5
#define MAX_FS_EVENTS   256

// ── Color Pair IDs ────────────────────────────────────
#define CLR_TITLE    1
#define CLR_MENU     2
#define CLR_SELECT   3
#define CLR_WARN     4
#define CLR_DANGER   5
#define CLR_OK       6
#define CLR_BORDER   7
#define CLR_BAR_LOW  8
#define CLR_BAR_MID  9
#define CLR_BAR_HIGH 10

// ── Column X positions ────────────────────────────────
#define COL_PID      2
#define COL_NAME     10
#define COL_USER     42
#define COL_STATE    58
#define COL_CPU      62
#define COL_MEM      74
#define COL_VIRT     87
#define COL_THREADS  100
#define COL_STARTED  110

long clk_tck;
volatile int keep_running = 1;

// ── Structs ───────────────────────────────────────────
typedef struct {
    int   pid;
    char  name[64];
    char  state;
    float cpu;
    long  mem_kb;
    long  vmsize_kb;
    int   threads;
    char  start_time[32];
    char  user[32];
    int   suspicious;
    int   fd_count;
    int   fd_limit;
} ProcessInfo;

typedef struct {
    char path[512];
    char event_type[32];
    char timestamp[32];
    int  suspicious;
} FSEvent;

typedef struct {
    char   path[256];
    mode_t mode;
    char   perm_str[12];
    uid_t  uid;
    gid_t  gid;
    char   owner[32];
    int    world_writable;
    int    suid;
    int    sgid;
} PermEntry;

// ── Shared state ──────────────────────────────────────
pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t fs_lock   = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t perm_lock = PTHREAD_MUTEX_INITIALIZER;

ProcessInfo shared_procs[1024];
int         shared_count = 0;

FSEvent     fs_events[MAX_FS_EVENTS];
int         fs_event_count = 0;

PermEntry   perm_entries[512];
int         perm_count = 0;

int         alert_active = 0;
char        alert_msg[128] = "";

static const char *WATCH_DIRS[] = {
    "/etc", "/bin", "/usr/bin", "/tmp", "/var/tmp", "/home", NULL
};
static const char *AUDIT_PATHS[] = {
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/bin/bash", "/usr/bin/sudo", "/tmp", "/var/log", NULL
};

// ── inotify fd (global so shutdown can close it) ──────
static int g_ifd = -1;

// ═══════════════════════════════════════════════════
//  HELPERS
// ═══════════════════════════════════════════════════

static void init_colors(void) {
    start_color();
    use_default_colors();
    init_pair(CLR_TITLE,    COLOR_CYAN,   COLOR_BLACK);
    init_pair(CLR_MENU,     COLOR_WHITE,  COLOR_BLACK);
    init_pair(CLR_SELECT,   COLOR_BLACK,  COLOR_CYAN);
    init_pair(CLR_WARN,     COLOR_YELLOW, COLOR_BLACK);
    init_pair(CLR_DANGER,   COLOR_RED,    COLOR_BLACK);
    init_pair(CLR_OK,       COLOR_GREEN,  COLOR_BLACK);
    init_pair(CLR_BORDER,   COLOR_BLUE,   COLOR_BLACK);
    init_pair(CLR_BAR_LOW,  COLOR_GREEN,  COLOR_GREEN);
    init_pair(CLR_BAR_MID,  COLOR_YELLOW, COLOR_YELLOW);
    init_pair(CLR_BAR_HIGH, COLOR_RED,    COLOR_RED);
}

static void draw_border(const char *title) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    attron(COLOR_PAIR(CLR_BORDER));
    box(stdscr, 0, 0);
    attroff(COLOR_PAIR(CLR_BORDER));
    int tx = (cols - (int)strlen(title)) / 2;
    if (tx < 1) tx = 1;
    attron(COLOR_PAIR(CLR_TITLE) | A_BOLD);
    mvprintw(0, tx, " %s ", title);
    attroff(COLOR_PAIR(CLR_TITLE) | A_BOLD);
    attron(COLOR_PAIR(CLR_MENU));
    mvprintw(rows - 1, 2, " [UP/DOWN] Navigate   [ENTER] Select   [Q] Quit ");
    attroff(COLOR_PAIR(CLR_MENU));
}

static void draw_table_header(int row) {
    attron(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);
    mvprintw(row, COL_PID,     "%-6s",  "PID");
    mvprintw(row, COL_NAME,    "%-30s", "PROCESS NAME");
    mvprintw(row, COL_USER,    "%-14s", "USER");
    mvprintw(row, COL_STATE,   "%-3s",  "ST");
    mvprintw(row, COL_CPU,     "%10s",  "CPU(s)");
    mvprintw(row, COL_MEM,     "%11s",  "MEM(KB)");
    mvprintw(row, COL_VIRT,    "%11s",  "VIRT(KB)");
    mvprintw(row, COL_THREADS, "%7s",   "THREADS");
    mvprintw(row, COL_STARTED, "%-18s", "STARTED");
    attroff(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);
}

static void draw_process_row(int row, const ProcessInfo *p, int cpair) {
    attron(COLOR_PAIR(cpair));
    mvprintw(row, COL_PID,     "%-6d",   p->pid);
    mvprintw(row, COL_NAME,    "%-30s",  p->name);
    mvprintw(row, COL_USER,    "%-14s",  p->user);
    mvprintw(row, COL_STATE,   "%c",     p->state);
    mvprintw(row, COL_CPU,     "%10.2f", p->cpu);
    mvprintw(row, COL_MEM,     "%11ld",  p->mem_kb);
    mvprintw(row, COL_VIRT,    "%11ld",  p->vmsize_kb);
    mvprintw(row, COL_THREADS, "%7d",    p->threads);
    mvprintw(row, COL_STARTED, "%-18s",  p->start_time);
    attroff(COLOR_PAIR(cpair));
}

static void draw_mini_bar(int row, int col, float val, float maxv, int w) {
    int filled = (maxv > 0.0f) ? (int)((val / maxv) * (float)w) : 0;
    if (filled > w) filled = w;
    for (int j = 0; j < w; j++) {
        if (j < filled) {
            int p = (filled > (int)(w * 0.75f)) ? CLR_BAR_HIGH :
                    (filled > (int)(w * 0.40f)) ? CLR_BAR_MID  : CLR_BAR_LOW;
            attron(COLOR_PAIR(p));  mvprintw(row, col+j, " "); attroff(COLOR_PAIR(p));
        } else {
            attron(COLOR_PAIR(CLR_BORDER)); mvprintw(row, col+j, "."); attroff(COLOR_PAIR(CLR_BORDER));
        }
    }
}

static void mode_to_str(mode_t m, char *out) {
    out[0]  = S_ISDIR(m) ? 'd' : '-';
    out[1]  = (m & S_IRUSR) ? 'r' : '-';
    out[2]  = (m & S_IWUSR) ? 'w' : '-';
    out[3]  = (m & S_IXUSR) ? ((m & S_ISUID) ? 's' : 'x') : '-';
    out[4]  = (m & S_IRGRP) ? 'r' : '-';
    out[5]  = (m & S_IWGRP) ? 'w' : '-';
    out[6]  = (m & S_IXGRP) ? ((m & S_ISGID) ? 's' : 'x') : '-';
    out[7]  = (m & S_IROTH) ? 'r' : '-';
    out[8]  = (m & S_IWOTH) ? 'w' : '-';
    out[9]  = (m & S_IXOTH) ? 'x' : '-';
    out[10] = '\0';
}

static void draw_alert_banner(int row, int cols) {
    if (!alert_active) return;
    attron(COLOR_PAIR(CLR_DANGER) | A_BOLD | A_BLINK);
    mvprintw(row, 2, "!! %-*s", cols - 6, alert_msg);
    attroff(COLOR_PAIR(CLR_DANGER) | A_BOLD | A_BLINK);
}

static void ensure_log_dir(void) {
    struct stat st = {0};
    if (stat("../log", &st) == -1)
        mkdir("../log", 0755);
}

// ═══════════════════════════════════════════════════
//  STARTUP LOADER  (Fixed ASCII art: LiteGuard)
// ═══════════════════════════════════════════════════

static void show_loader(void) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    int bar_width = cols - 20;
    if (bar_width < 10) bar_width = 10;

    for (int i = 1; i <= 100; i++) {
        clear();
        draw_border("LiteGuard :: Initializing");

        // LiteGuard — verified letter-by-letter
        int ax = (cols - 56) / 2;
        if (ax < 1) ax = 1;
        attron(COLOR_PAIR(CLR_TITLE) | A_BOLD);
        mvprintw(rows/2 - 5, ax, " _     _ _       ____                     _ ");
        mvprintw(rows/2 - 4, ax, "| |   (_) |_ ___|/ ___|_   _  __ _ _ __ __| |");
        mvprintw(rows/2 - 3, ax, "| |   | | __/ _ \\ |  _| | | |/ _` | '__/ _` |");
        mvprintw(rows/2 - 2, ax, "| |___| | ||  __/ |_| | |_| | (_| | | | (_| |");
        mvprintw(rows/2 - 1, ax, "|_____|_|\\__|\\___|\\___|\\__,_|\\__,_|_|  \\__,_|");
        attroff(COLOR_PAIR(CLR_TITLE) | A_BOLD);

        const char *msg;
        if      (i < 20) msg = "Initializing kernel modules...";
        else if (i < 40) msg = "Loading signature database...";
        else if (i < 60) msg = "Starting file system monitor...";
        else if (i < 80) msg = "Attaching to /proc filesystem...";
        else if (i < 95) msg = "Spawning daemon threads...";
        else              msg = "LiteGuard ready!";

        attron(COLOR_PAIR(CLR_MENU));
        mvprintw(rows/2 + 1, (cols - (int)strlen(msg)) / 2, "%s", msg);
        attroff(COLOR_PAIR(CLR_MENU));

        int filled = (i * bar_width) / 100;
        int bx = (cols - bar_width) / 2;
        int by = rows / 2 + 3;

        attron(COLOR_PAIR(CLR_WARN) | A_BOLD);
        mvprintw(by - 1, cols/2 - 2, "%3d%%", i);
        attroff(COLOR_PAIR(CLR_WARN) | A_BOLD);

        attron(COLOR_PAIR(CLR_BORDER));
        mvprintw(by, bx - 1, "[");
        mvprintw(by, bx + bar_width, "]");
        attroff(COLOR_PAIR(CLR_BORDER));

        for (int j = 0; j < bar_width; j++) {
            if (j < filled) {
                int p = (i < 40) ? CLR_BAR_LOW : (i < 75) ? CLR_BAR_MID : CLR_BAR_HIGH;
                attron(COLOR_PAIR(p));  mvprintw(by, bx+j, " "); attroff(COLOR_PAIR(p));
            } else {
                attron(COLOR_PAIR(CLR_BORDER)); mvprintw(by, bx+j, "."); attroff(COLOR_PAIR(CLR_BORDER));
            }
        }
        refresh();
        usleep(30000);
    }

    attron(COLOR_PAIR(CLR_OK) | A_BOLD);
    mvprintw(rows/2 + 5, (cols - 18) / 2, "  System Ready!  ");
    attroff(COLOR_PAIR(CLR_OK) | A_BOLD);
    refresh();
    sleep(1);
}

// ═══════════════════════════════════════════════════
//  PROCESS READER
// ═══════════════════════════════════════════════════

static int read_processes(ProcessInfo *procs, int max) {
    DIR *d = opendir("/proc");
    if (!d) return 0;

    long boot_time = 0;
    char line[256];

    FILE *sf = fopen("/proc/stat", "r");
    if (sf) {
        while (fgets(line, sizeof(line), sf))
            if (strncmp(line, "btime", 5) == 0) { sscanf(line, "btime %ld", &boot_time); break; }
        fclose(sf);
    }

    clk_tck = sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) clk_tck = 100;

    struct dirent *entry;
    int count = 0;

    while ((entry = readdir(d)) != NULL && count < max) {
        if (!isdigit((unsigned char)entry->d_name[0])) continue;

        int  pid = atoi(entry->d_name);
        char path[64];
        long vmrss = 0, vmsize = 0;
        int  threads = 1;
        char pname[64] = "unknown";
        char state     = '?';
        char user[32]  = "unknown";
        long utime = 0, stime = 0, starttime = 0;

        snprintf(path, sizeof(path), "/proc/%d/status", pid);
        FILE *f = fopen(path, "r");
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                if      (strncmp(line, "Name:",    5) == 0) sscanf(line, "Name: %63s",   pname);
                else if (strncmp(line, "State:",   6) == 0) sscanf(line, "State: %c",    &state);
                else if (strncmp(line, "VmRSS:",   6) == 0) sscanf(line, "VmRSS: %ld",  &vmrss);
                else if (strncmp(line, "VmSize:",  7) == 0) sscanf(line, "VmSize: %ld", &vmsize);
                else if (strncmp(line, "Threads:", 8) == 0) sscanf(line, "Threads: %d", &threads);
                else if (strncmp(line, "Uid:",     4) == 0) {
                    int uid = 0; sscanf(line, "Uid: %d", &uid);
                    struct passwd *pw = getpwuid((uid_t)uid);
                    if (pw) strncpy(user, pw->pw_name, 31);
                    else    snprintf(user, 32, "%d", uid);
                }
            }
            fclose(f);
        }

        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        f = fopen(path, "r");
        if (f) {
            char tmp[512];
            if (fgets(tmp, sizeof(tmp), f)) {
                char *p = strrchr(tmp, ')');
                if (p) {
                    long d1, d2, d3, d4, d5;
                    unsigned long u1, u2, u3, u4, u5;
                    sscanf(p + 2,
                        "%c %ld %ld %ld %ld %ld "
                        "%lu %lu %lu %lu %lu "
                        "%ld %ld %ld %ld %ld %ld "
                        "%lu %lu %ld",
                        &state,
                        &d1,&d2,&d3,&d4,&d5,
                        &u1,&u2,&u3,&u4,&u5,
                        &utime,&stime,
                        &d1,&d2,&d3,&d4,
                        &u1,&u2,
                        &starttime);
                }
            }
            fclose(f);
        }

        if (boot_time > 0 && starttime > 0) {
            time_t ps = boot_time + (starttime / clk_tck);
            struct tm *tm_info = localtime(&ps);
            strftime(procs[count].start_time, 32, "%d-%m %H:%M:%S", tm_info);
        } else {
            strcpy(procs[count].start_time, "N/A");
        }

        char fd_path[64];
        snprintf(fd_path, sizeof(fd_path), "/proc/%d/fd", pid);
        DIR *fd_dir = opendir(fd_path);
        int fd_count = 0;
        if (fd_dir) {
            struct dirent *fe;
            while ((fe = readdir(fd_dir)) != NULL)
                if (fe->d_name[0] != '.') fd_count++;
            closedir(fd_dir);
        }

        int fd_limit = 1024;
        char lim_path[64];
        snprintf(lim_path, sizeof(lim_path), "/proc/%d/limits", pid);
        FILE *lf = fopen(lim_path, "r");
        if (lf) {
            char ll[256];
            while (fgets(ll, sizeof(ll), lf))
                if (strncmp(ll, "Max open files", 14) == 0) {
                    sscanf(ll, "Max open files %d", &fd_limit); break;
                }
            fclose(lf);
        }

        procs[count].pid       = pid;
        strncpy(procs[count].name, pname, 63); procs[count].name[63] = '\0';
        strncpy(procs[count].user, user,  31); procs[count].user[31] = '\0';
        procs[count].state     = state;
        procs[count].cpu       = (float)(utime + stime) / (float)clk_tck;
        procs[count].mem_kb    = vmrss;
        procs[count].vmsize_kb = vmsize;
        procs[count].threads   = threads;
        procs[count].fd_count  = fd_count;
        procs[count].fd_limit  = fd_limit;
        procs[count].suspicious = (vmrss > MEM_THRESHOLD ||
                                   (utime + stime) > 5000 ||
                                   fd_count > 100);
        count++;
    }
    closedir(d);
    return count;
}

static int cmp_cpu(const void *a, const void *b) {
    float ca = ((const ProcessInfo*)a)->cpu;
    float cb = ((const ProcessInfo*)b)->cpu;
    return (cb > ca) ? 1 : (cb < ca) ? -1 : 0;
}

// ═══════════════════════════════════════════════════
//  BACKGROUND THREADS
// ═══════════════════════════════════════════════════

static void *scanner_thread(void *arg) {
    (void)arg;
    while (keep_running) {
        ProcessInfo tmp[1024];
        int n = read_processes(tmp, 1024);
        pthread_mutex_lock(&proc_lock);
        memcpy(shared_procs, tmp, (size_t)n * sizeof(ProcessInfo));
        shared_count = n;
        pthread_mutex_unlock(&proc_lock);

        // Sleep in 200ms ticks so exit is near-instant
        for (int t = 0; t < REFRESH_SECS * 5 && keep_running; t++)
            usleep(200000);
    }
    return NULL;
}

static void *fs_monitor_thread(void *arg) {
    (void)arg;
    g_ifd = inotify_init();
    if (g_ifd < 0) return NULL;

    for (int i = 0; WATCH_DIRS[i]; i++)
        inotify_add_watch(g_ifd, WATCH_DIRS[i],
            IN_CREATE | IN_DELETE | IN_MODIFY |
            IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB);

    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));

    while (keep_running) {
        int len = (int)read(g_ifd, buf, sizeof(buf));
        if (len < 0) break;  // closed on exit -> break

        int i = 0;
        while (i < len) {
            struct inotify_event *ev = (struct inotify_event *)&buf[i];
            if (ev->len > 0) {
                FSEvent e;
                snprintf(e.path, sizeof(e.path), "%.500s", ev->name);

                if      (ev->mask & IN_CREATE)     strcpy(e.event_type, "CREATED");
                else if (ev->mask & IN_DELETE)     strcpy(e.event_type, "DELETED");
                else if (ev->mask & IN_MODIFY)     strcpy(e.event_type, "MODIFIED");
                else if (ev->mask & IN_ATTRIB)     strcpy(e.event_type, "CHMOD");
                else if (ev->mask & IN_MOVED_FROM) strcpy(e.event_type, "MOVED_FROM");
                else if (ev->mask & IN_MOVED_TO)   strcpy(e.event_type, "MOVED_TO");
                else                               strcpy(e.event_type, "EVENT");

                e.suspicious = (strncmp(e.path, "/etc", 4) == 0 ||
                                strncmp(e.path, "/bin", 4) == 0);

                time_t now = time(NULL);
                strftime(e.timestamp, 32, "%H:%M:%S", localtime(&now));

                pthread_mutex_lock(&fs_lock);
                if (fs_event_count < MAX_FS_EVENTS) {
                    fs_events[fs_event_count++] = e;
                } else {
                    memmove(fs_events, fs_events + 1,
                            (MAX_FS_EVENTS - 1) * sizeof(FSEvent));
                    fs_events[MAX_FS_EVENTS - 1] = e;
                }
                if (e.suspicious) {
                    alert_active = 1;
                    snprintf(alert_msg, sizeof(alert_msg),
                             "ALERT: FS %.12s on %.90s", e.event_type, e.path);
                }
                pthread_mutex_unlock(&fs_lock);
            }
            i += (int)(sizeof(struct inotify_event) + ev->len);
        }
    }
    close(g_ifd);
    g_ifd = -1;
    return NULL;
}

static void *perm_audit_thread(void *arg) {
    (void)arg;
    while (keep_running) {
        PermEntry tmp[512];
        int count = 0;
        for (int i = 0; AUDIT_PATHS[i] && count < 512; i++) {
            struct stat st;
            if (stat(AUDIT_PATHS[i], &st) != 0) continue;
            PermEntry e;
            strncpy(e.path, AUDIT_PATHS[i], 255); e.path[255] = '\0';
            e.mode           = st.st_mode;
            e.uid            = st.st_uid;
            e.gid            = st.st_gid;
            e.world_writable = (st.st_mode & S_IWOTH) ? 1 : 0;
            e.suid           = (st.st_mode & S_ISUID) ? 1 : 0;
            e.sgid           = (st.st_mode & S_ISGID) ? 1 : 0;
            mode_to_str(st.st_mode, e.perm_str);
            struct passwd *pw = getpwuid(st.st_uid);
            strncpy(e.owner, pw ? pw->pw_name : "unknown", 31); e.owner[31] = '\0';
            if (e.suid) {
                alert_active = 1;
                snprintf(alert_msg, sizeof(alert_msg),
                         "ALERT: SUID on %.80s owner %.20s", e.path, e.owner);
            }
            tmp[count++] = e;
        }
        pthread_mutex_lock(&perm_lock);
        memcpy(perm_entries, tmp, (size_t)count * sizeof(PermEntry));
        perm_count = count;
        pthread_mutex_unlock(&perm_lock);

        // Sleep in 200ms ticks so exit is near-instant
        for (int t = 0; t < PERM_SECS * 5 && keep_running; t++)
            usleep(200000);
    }
    return NULL;
}

// ── Snapshot helpers ──────────────────────────────
static int get_procs(ProcessInfo *dst) {
    pthread_mutex_lock(&proc_lock);
    int n = shared_count;
    memcpy(dst, shared_procs, (size_t)n * sizeof(ProcessInfo));
    pthread_mutex_unlock(&proc_lock);
    return n;
}

static int get_fs(FSEvent *dst) {
    pthread_mutex_lock(&fs_lock);
    int n = fs_event_count;
    memcpy(dst, fs_events, (size_t)n * sizeof(FSEvent));
    pthread_mutex_unlock(&fs_lock);
    return n;
}

static int get_perm(PermEntry *dst) {
    pthread_mutex_lock(&perm_lock);
    int n = perm_count;
    memcpy(dst, perm_entries, (size_t)n * sizeof(PermEntry));
    pthread_mutex_unlock(&perm_lock);
    return n;
}

// ═══════════════════════════════════════════════════
//  OPTION 1 – Top CPU
// ═══════════════════════════════════════════════════

static void show_top_cpu(void) {
    ProcessInfo procs[1024];
    int n = get_procs(procs);
    qsort(procs, (size_t)n, sizeof(ProcessInfo), cmp_cpu);

    int rows, cols;
    clear(); draw_border("LiteGuard :: Top CPU Consuming Processes");
    draw_table_header(2);
    getmaxyx(stdscr, rows, cols);
    attron(COLOR_PAIR(CLR_BORDER)); mvhline(3, 2, ACS_HLINE, cols-4); attroff(COLOR_PAIR(CLR_BORDER));

    int limit = rows - 8; if (limit > 20) limit = 20;
    for (int i = 0; i < limit && i < n; i++) {
        int p = (procs[i].cpu > 100) ? CLR_DANGER : (procs[i].cpu > 30) ? CLR_WARN : CLR_OK;
        draw_process_row(4 + i, &procs[i], p);
    }

    draw_alert_banner(rows-3, cols);
    attron(COLOR_PAIR(CLR_WARN)); mvprintw(rows-2, 2, "Press any key to return..."); attroff(COLOR_PAIR(CLR_WARN));
    refresh(); getch();
}

// ═══════════════════════════════════════════════════
//  OPTION 2 – Suspicious
// ═══════════════════════════════════════════════════

static void show_suspicious(void) {
    ProcessInfo procs[1024];
    int n = get_procs(procs);

    int rows, cols;
    clear(); draw_border("LiteGuard :: Suspicious Processes");
    getmaxyx(stdscr, rows, cols);

    attron(COLOR_PAIR(CLR_DANGER)|A_BOLD|A_UNDERLINE);
    mvprintw(2, COL_PID,  "%-6s",  "PID");
    mvprintw(2, COL_NAME, "%-30s", "PROCESS NAME");
    mvprintw(2, COL_USER, "%-14s", "USER");
    mvprintw(2, COL_CPU,  "%10s",  "CPU(s)");
    mvprintw(2, COL_MEM,  "%11s",  "MEM(KB)");
    mvprintw(2, 100,      "%-20s", "REASON");
    attroff(COLOR_PAIR(CLR_DANGER)|A_BOLD|A_UNDERLINE);
    attron(COLOR_PAIR(CLR_BORDER)); mvhline(3,2,ACS_HLINE,cols-4); attroff(COLOR_PAIR(CLR_BORDER));

    int row = 4, found = 0;
    for (int i = 0; i < n && row < rows-5; i++) {
        if (!procs[i].suspicious) continue;
        found++;
        char reason[64] = "";
        if (procs[i].mem_kb > MEM_THRESHOLD)             strcat(reason, "HIGH_MEM ");
        if ((long)(procs[i].cpu*(float)clk_tck) > 5000)  strcat(reason, "HIGH_CPU ");
        if (procs[i].fd_count > 100)                      strcat(reason, "HIGH_FD");
        if (!reason[0]) strcpy(reason, "ANOMALY");

        attron(COLOR_PAIR(CLR_DANGER));
        mvprintw(row, COL_PID,  "%-6d",  procs[i].pid);
        mvprintw(row, COL_NAME, "%-30s", procs[i].name);
        mvprintw(row, COL_USER, "%-14s", procs[i].user);
        mvprintw(row, COL_CPU,  "%10.2f",procs[i].cpu);
        mvprintw(row, COL_MEM,  "%11ld", procs[i].mem_kb);
        mvprintw(row, 100,      "%-20s", reason);
        attroff(COLOR_PAIR(CLR_DANGER));
        row++;
    }

    if (!found) {
        attron(COLOR_PAIR(CLR_OK)|A_BOLD);
        mvprintw(rows/2, (cols-32)/2, " No suspicious processes found. ");
        attroff(COLOR_PAIR(CLR_OK)|A_BOLD);
    }
    draw_alert_banner(rows-3, cols);
    attron(COLOR_PAIR(CLR_WARN)); mvprintw(rows-2,2,"Press any key to return..."); attroff(COLOR_PAIR(CLR_WARN));
    refresh(); getch();
}

// ═══════════════════════════════════════════════════
//  OPTION 3 – All Processes (scrollable)
// ═══════════════════════════════════════════════════

static void show_all_processes(void) {
    ProcessInfo procs[1024];
    int n = get_procs(procs);

    for (int i = 0; i < n-1; i++)
        for (int j = i+1; j < n; j++)
            if (procs[j].pid < procs[i].pid) {
                ProcessInfo t = procs[i]; procs[i] = procs[j]; procs[j] = t;
            }

    int rows, cols, offset = 0;
    while (1) {
        getmaxyx(stdscr, rows, cols);
        clear(); draw_border("LiteGuard :: All Processes");
        draw_table_header(2);
        attron(COLOR_PAIR(CLR_BORDER)); mvhline(3,2,ACS_HLINE,cols-4); attroff(COLOR_PAIR(CLR_BORDER));

        int dr = rows - 8;
        for (int i = 0; i < dr && (i+offset) < n; i++) {
            ProcessInfo *p = &procs[i+offset];
            int cp = p->suspicious ? CLR_DANGER :
                     p->state=='R' ? CLR_OK :
                     p->state=='Z' ? CLR_WARN : CLR_MENU;
            draw_process_row(4+i, p, cp);
        }

        attron(COLOR_PAIR(CLR_BORDER));
        mvprintw(rows-4, 2, "Showing %d-%d of %d",
            offset+1, (offset+dr < n) ? offset+dr : n, n);
        attroff(COLOR_PAIR(CLR_BORDER));
        draw_alert_banner(rows-3, cols);
        attron(COLOR_PAIR(CLR_OK));    mvprintw(rows-2,2,"R=Run ");  attroff(COLOR_PAIR(CLR_OK));
        attron(COLOR_PAIR(CLR_MENU));  mvprintw(rows-2,9,"S=Sleep "); attroff(COLOR_PAIR(CLR_MENU));
        attron(COLOR_PAIR(CLR_WARN));  mvprintw(rows-2,19,"Z=Zombie "); attroff(COLOR_PAIR(CLR_WARN));
        attron(COLOR_PAIR(CLR_DANGER));mvprintw(rows-2,30,"RED=Susp "); attroff(COLOR_PAIR(CLR_DANGER));
        attron(COLOR_PAIR(CLR_WARN));  mvprintw(rows-2,42,"[PgUp/PgDn/Arrows] Scroll  [Q] Back"); attroff(COLOR_PAIR(CLR_WARN));
        refresh();

        int ch = getch();
        if (ch == KEY_UP    && offset > 0)       offset--;
        if (ch == KEY_DOWN  && offset+dr < n)    offset++;
        if (ch == KEY_NPAGE) { offset += dr; if (offset > n-dr) offset = (n > dr ? n-dr : 0); }
        if (ch == KEY_PPAGE) { offset -= dr; if (offset < 0) offset = 0; }
        if (ch == 'q' || ch == 'Q') break;
    }
}

// ═══════════════════════════════════════════════════
//  OPTION 4 – Log All Processes
// ═══════════════════════════════════════════════════

static void log_all_processes(void) {
    ProcessInfo procs[1024];
    int n = get_procs(procs);

    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    ensure_log_dir();

    FILE *log = fopen(LOG_FILE, "a");
    if (!log) {
        clear(); draw_border("LiteGuard :: Logger");
        attron(COLOR_PAIR(CLR_DANGER)|A_BOLD);
        mvprintw(rows/2, (cols-50)/2, "ERROR: Cannot open %s (try sudo)", LOG_FILE);
        attroff(COLOR_PAIR(CLR_DANGER)|A_BOLD);
        refresh(); getch(); return;
    }

    time_t now = time(NULL);
    char *ts = ctime(&now); ts[strlen(ts)-1] = '\0';
    fprintf(log, "\n===== PROCESS SNAPSHOT [%s] =====\n", ts);
    fprintf(log, "%-6s %-30s %-14s %1s %9s %11s %11s %7s %-18s %s\n",
        "PID","NAME","USER","S","CPU(s)","MEM(KB)","VIRT(KB)","THREADS","STARTED","STATUS");
    for (int i = 0; i < n; i++)
        fprintf(log, "%-6d %-30s %-14s %c %9.2f %11ld %11ld %7d %-18s %s\n",
            procs[i].pid, procs[i].name, procs[i].user, procs[i].state,
            procs[i].cpu, procs[i].mem_kb, procs[i].vmsize_kb,
            procs[i].threads, procs[i].start_time,
            procs[i].suspicious ? "[SUSPICIOUS]" : "[OK]");
    fprintf(log, "===== END (%d processes) =====\n", n);
    fclose(log);

    clear(); draw_border("LiteGuard :: Logger");
    getmaxyx(stdscr, rows, cols);
    attron(COLOR_PAIR(CLR_OK)|A_BOLD);
    mvprintw(rows/2-1, (cols-38)/2, " %d processes logged successfully! ", n);
    attroff(COLOR_PAIR(CLR_OK)|A_BOLD);
    attron(COLOR_PAIR(CLR_MENU));
    mvprintw(rows/2+1, (cols-50)/2, "Saved: %s", LOG_FILE);
    attroff(COLOR_PAIR(CLR_MENU));
    attron(COLOR_PAIR(CLR_WARN)); mvprintw(rows-2,2,"Press any key to return..."); attroff(COLOR_PAIR(CLR_WARN));
    refresh(); getch();
}

// ═══════════════════════════════════════════════════
//  OPTION 5 – Live Dashboard
// ═══════════════════════════════════════════════════

static void show_live_dashboard(void) {
    int rows, cols;
    timeout(2000);

    while (1) {
        getmaxyx(stdscr, rows, cols);
        clear();
        draw_border("LiteGuard :: Live Dashboard  [Auto-refresh 2s]");

        int half = rows / 2;

        attron(COLOR_PAIR(CLR_TITLE)|A_BOLD);
        mvprintw(1,2,"[ Top 5 CPU Processes ]");
        attroff(COLOR_PAIR(CLR_TITLE)|A_BOLD);

        attron(COLOR_PAIR(CLR_TITLE)|A_UNDERLINE);
        mvprintw(2,2,"%-6s","PID");  mvprintw(2,10,"%-22s","PROCESS");
        mvprintw(2,34,"%-10s","USER"); mvprintw(2,46,"%8s","CPU(s)");
        mvprintw(2,56,"%10s","MEM(KB)"); mvprintw(2,68,"  CPU BAR");
        attroff(COLOR_PAIR(CLR_TITLE)|A_UNDERLINE);
        attron(COLOR_PAIR(CLR_BORDER)); mvhline(3,2,ACS_HLINE,cols-4); attroff(COLOR_PAIR(CLR_BORDER));

        ProcessInfo procs[1024]; int n = get_procs(procs);
        qsort(procs, (size_t)n, sizeof(ProcessInfo), cmp_cpu);
        float maxcpu = (n > 0) ? procs[0].cpu : 1.0f;
        int tl = (half-6 < 5) ? half-6 : 5;
        for (int i = 0; i < tl && i < n; i++) {
            int p = (procs[i].cpu>100) ? CLR_DANGER : (procs[i].cpu>30) ? CLR_WARN : CLR_OK;
            attron(COLOR_PAIR(p));
            mvprintw(4+i,2,"%-6d",procs[i].pid);
            mvprintw(4+i,10,"%-22s",procs[i].name);
            mvprintw(4+i,34,"%-10s",procs[i].user);
            mvprintw(4+i,46,"%8.2f",procs[i].cpu);
            mvprintw(4+i,56,"%10ld",procs[i].mem_kb);
            attroff(COLOR_PAIR(p));
            draw_mini_bar(4+i, 68, procs[i].cpu, maxcpu > 0 ? maxcpu : 1.0f, 20);
        }

        attron(COLOR_PAIR(CLR_BORDER)); mvhline(half,1,ACS_HLINE,cols-2); attroff(COLOR_PAIR(CLR_BORDER));
        attron(COLOR_PAIR(CLR_TITLE)|A_BOLD); mvprintw(half,2,"[ Last 5 FS Events ]"); attroff(COLOR_PAIR(CLR_TITLE)|A_BOLD);

        attron(COLOR_PAIR(CLR_TITLE)|A_UNDERLINE);
        mvprintw(half+1,2,"%-10s","TIME"); mvprintw(half+1,14,"%-14s","EVENT");
        mvprintw(half+1,30,"%-14s","STATUS"); mvprintw(half+1,46,"%-50s","PATH");
        attroff(COLOR_PAIR(CLR_TITLE)|A_UNDERLINE);
        attron(COLOR_PAIR(CLR_BORDER)); mvhline(half+2,2,ACS_HLINE,cols-4); attroff(COLOR_PAIR(CLR_BORDER));

        FSEvent lev[MAX_FS_EVENTS]; int lc = get_fs(lev);
        int sfrom = (lc > 5) ? lc-5 : 0, frow = half+3;
        if (!lc) { attron(COLOR_PAIR(CLR_MENU)); mvprintw(half+3,2,"No FS events yet..."); attroff(COLOR_PAIR(CLR_MENU)); }
        for (int i = sfrom; i < lc && frow < rows-3; i++, frow++) {
            int p = lev[i].suspicious ? CLR_DANGER :
                    (strcmp(lev[i].event_type,"DELETED")==0) ? CLR_WARN : CLR_OK;
            attron(COLOR_PAIR(p));
            mvprintw(frow,2,"%-10s",lev[i].timestamp);
            mvprintw(frow,14,"%-14s",lev[i].event_type);
            mvprintw(frow,30,"%-14s",lev[i].suspicious?"[ALERT!]":"[OK]");
            mvprintw(frow,46,"%-50s",lev[i].path);
            attroff(COLOR_PAIR(p));
        }

        draw_alert_banner(rows-3, cols);
        attron(COLOR_PAIR(CLR_BORDER));
        mvprintw(rows-2,2,"Procs:%d  FS-Events:%d  [C] Clear Alert  [Q] Back",n,lc);
        attroff(COLOR_PAIR(CLR_BORDER));
        refresh();

        int ch = getch();
        if (ch=='q'||ch=='Q') break;
        if (ch=='c'||ch=='C') { alert_active=0; memset(alert_msg,0,sizeof(alert_msg)); }
        // ERR = timeout → just refresh
    }
    timeout(-1);
}

// ═══════════════════════════════════════════════════
//  OPTION 6 – FS Events
// ═══════════════════════════════════════════════════

static void show_fs_events(void) {
    int rows, cols, offset = 0;
    timeout(1000);

    while (1) {
        getmaxyx(stdscr, rows, cols);
        clear(); draw_border("LiteGuard :: Real-time File System Events");

        attron(COLOR_PAIR(CLR_TITLE)|A_BOLD|A_UNDERLINE);
        mvprintw(2,2,"%-10s","TIME"); mvprintw(2,14,"%-14s","EVENT");
        mvprintw(2,30,"%-10s","STATUS"); mvprintw(2,42,"%-55s","PATH");
        attroff(COLOR_PAIR(CLR_TITLE)|A_BOLD|A_UNDERLINE);
        attron(COLOR_PAIR(CLR_BORDER)); mvhline(3,2,ACS_HLINE,cols-4); attroff(COLOR_PAIR(CLR_BORDER));

        FSEvent lev[MAX_FS_EVENTS]; int lc = get_fs(lev);
        int dr = rows-8;
        for (int i = 0; i < dr && (i+offset) < lc; i++) {
            FSEvent *e = &lev[lc-1-i-offset];
            int p = e->suspicious ? CLR_DANGER :
                    (strcmp(e->event_type,"DELETED")==0) ? CLR_WARN : CLR_OK;
            attron(COLOR_PAIR(p));
            mvprintw(4+i,2,"%-10s",e->timestamp);
            mvprintw(4+i,14,"%-14s",e->event_type);
            mvprintw(4+i,30,"%-10s",e->suspicious?"[ALERT!]":"[OK]");
            mvprintw(4+i,42,"%-55s",e->path);
            attroff(COLOR_PAIR(p));
        }

        attron(COLOR_PAIR(CLR_BORDER));
        mvprintw(rows-4,2,"Total:%d events | Watching: /etc /bin /usr/bin /tmp /home",lc);
        attroff(COLOR_PAIR(CLR_BORDER));
        draw_alert_banner(rows-3, cols);
        attron(COLOR_PAIR(CLR_WARN));
        mvprintw(rows-2,2,"[UP/DN] Scroll  [C] Clear Alert  [Q] Back");
        attroff(COLOR_PAIR(CLR_WARN));
        refresh();

        int ch = getch();
        if (ch==KEY_UP    && offset>0)       offset--;
        if (ch==KEY_DOWN  && offset+dr<lc)   offset++;
        if (ch=='c'||ch=='C') { alert_active=0; memset(alert_msg,0,sizeof(alert_msg)); }
        if (ch=='q'||ch=='Q') break;
    }
    timeout(-1);
}

// ═══════════════════════════════════════════════════
//  OPTION 7 – Open FD View
// ═══════════════════════════════════════════════════

static void show_fd_view(void) {
    int rows, cols;
    int offset = 0;

    while (1) {
        // Re-fetch and re-sort on every frame so data stays live
        ProcessInfo procs[1024];
        int n = get_procs(procs);

        // Sort by fd_count descending
        for (int i = 0; i < n - 1; i++)
            for (int j = i + 1; j < n; j++)
                if (procs[j].fd_count > procs[i].fd_count) {
                    ProcessInfo t = procs[i]; procs[i] = procs[j]; procs[j] = t;
                }

        getmaxyx(stdscr, rows, cols);
        clear();
        draw_border("LiteGuard :: Open File Descriptors by Process");

        attron(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);
        mvprintw(2,  2, "%-6s",  "PID");
        mvprintw(2, 10, "%-28s", "PROCESS NAME");
        mvprintw(2, 40, "%-14s", "USER");
        mvprintw(2, 56, "%8s",   "FD OPEN");
        mvprintw(2, 66, "%8s",   "FD LIM");
        mvprintw(2, 76, "%7s",   "USE%");
        mvprintw(2, 85, " FD BAR");
        attroff(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);

        attron(COLOR_PAIR(CLR_BORDER));
        mvhline(3, 2, ACS_HLINE, cols - 4);
        attroff(COLOR_PAIR(CLR_BORDER));

        int display_rows = rows - 8;

        // Clamp offset so it never goes out of bounds
        if (offset > n - display_rows) offset = n - display_rows;
        if (offset < 0)               offset = 0;

        for (int i = 0; i < display_rows && (i + offset) < n; i++) {
            ProcessInfo *proc = &procs[i + offset];
            float pct = proc->fd_limit > 0
                        ? 100.0f * (float)proc->fd_count / (float)proc->fd_limit
                        : 100.0f;
            int p = pct >= 80.0f ? CLR_DANGER :
                    pct >= 50.0f ? CLR_WARN   : CLR_OK;
            attron(COLOR_PAIR(p));
            mvprintw(4 + i,  2, "%-6d",  proc->pid);
            mvprintw(4 + i, 10, "%-28s", proc->name);
            mvprintw(4 + i, 40, "%-14s", proc->user);
            mvprintw(4 + i, 56, "%8d",   proc->fd_count);
            mvprintw(4 + i, 66, "%8d",   proc->fd_limit);
            mvprintw(4 + i, 76, "%6.1f", pct);
            attroff(COLOR_PAIR(p));
            draw_mini_bar(4 + i, 85, pct, 100.0f, 20);
        }

        // Scroll position counter
        attron(COLOR_PAIR(CLR_BORDER));
        mvprintw(rows - 4, 2, "Showing %d-%d of %d processes",
                 offset + 1,
                 (offset + display_rows < n) ? offset + display_rows : n,
                 n);
        attroff(COLOR_PAIR(CLR_BORDER));

        draw_alert_banner(rows - 3, cols);

        attron(COLOR_PAIR(CLR_WARN));
        mvprintw(rows - 2, 2,
                 "RED>=80%%  YELLOW>=50%%  GREEN=Normal"
                 "   [UP/DN] Scroll  [PgUp/PgDn]  [Q] Back");
        attroff(COLOR_PAIR(CLR_WARN));
        refresh();

        int ch = getch();
        switch (ch) {
            case KEY_UP:
                if (offset > 0) offset--;
                break;
            case KEY_DOWN:
                if (offset + display_rows < n) offset++;
                break;
            case KEY_PPAGE:   // Page Up
                offset -= display_rows;
                if (offset < 0) offset = 0;
                break;
            case KEY_NPAGE:   // Page Down
                offset += display_rows;
                if (offset > n - display_rows) offset = n - display_rows;
                if (offset < 0) offset = 0;
                break;
            case 'q': case 'Q':
                return;       // exit back to menu
        }
    }
}

// ═══════════════════════════════════════════════════
//  OPTION 8 – Permission Audit
// ═══════════════════════════════════════════════════

static void show_perm_audit(void) {
    PermEntry local[512];
    int n = get_perm(local);

    int rows, cols;

    while (1) {                            // <-- loop instead of one-shot
        getmaxyx(stdscr, rows, cols);
        clear();
        draw_border("LiteGuard :: File Permission / Access Audit");

        attron(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);
        mvprintw(2,  2, "%-12s", "PERMISSIONS");
        mvprintw(2, 16, "%-16s", "OWNER");
        mvprintw(2, 34, "%-8s",  "SUID");
        mvprintw(2, 44, "%-8s",  "SGID");
        mvprintw(2, 54, "%-12s", "WORLD-WRITE");
        mvprintw(2, 68, "%-40s", "PATH");
        attroff(COLOR_PAIR(CLR_TITLE) | A_BOLD | A_UNDERLINE);

        attron(COLOR_PAIR(CLR_BORDER));
        mvhline(3, 2, ACS_HLINE, cols - 4);
        attroff(COLOR_PAIR(CLR_BORDER));

        for (int i = 0; i < n && i < rows - 8; i++) {
            int p = (local[i].suid || local[i].world_writable) ? CLR_DANGER :
                     local[i].sgid                             ? CLR_WARN   : CLR_OK;
            attron(COLOR_PAIR(p));
            mvprintw(4 + i,  2, "%-12s", local[i].perm_str);
            mvprintw(4 + i, 16, "%-16s", local[i].owner);
            mvprintw(4 + i, 34, "%-8s",  local[i].suid          ? "YES !" : "no");
            mvprintw(4 + i, 44, "%-8s",  local[i].sgid          ? "YES"   : "no");
            mvprintw(4 + i, 54, "%-12s", local[i].world_writable ? "YES !" : "no");
            mvprintw(4 + i, 68, "%-40s", local[i].path);
            attroff(COLOR_PAIR(p));
        }

        draw_alert_banner(rows - 3, cols);
        attron(COLOR_PAIR(CLR_WARN));
        mvprintw(rows - 2, 2,
                 "RED=SUID/World-Write  YELLOW=SGID  GREEN=Safe   [Q] Back to Menu");
        attroff(COLOR_PAIR(CLR_WARN));
        refresh();

        int ch = getch();
        if (ch == 'q' || ch == 'Q') break;   // only Q exits
    }
}

// ═══════════════════════════════════════════════════
//  OPTION 9 – Export HTML Report
// ═══════════════════════════════════════════════════

static void html_write_css(FILE *f) {
    fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
          "<meta charset=\"UTF-8\">\n"
          "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
          "<title>LiteGuard Security Report</title>\n"
          "<style>\n"
          "*{box-sizing:border-box;margin:0;padding:0}\n"
          "body{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;"
              "color:#c9d1d9;padding:24px}\n"
          "h1{color:#58a6ff;font-size:2rem;margin-bottom:4px}\n"
          ".sub{color:#8b949e;font-size:.9rem;margin-bottom:24px}\n"
          ".kpi-row{display:flex;gap:16px;margin-bottom:28px;flex-wrap:wrap}\n"
          ".kpi{background:#161b22;border:1px solid #30363d;border-radius:8px;"
              "padding:16px 24px;min-width:160px;flex:1}\n"
          ".kpi .val{font-size:2rem;font-weight:700}\n"
          ".kpi .lbl{font-size:.8rem;color:#8b949e;margin-top:4px}\n"
          ".kpi.danger .val{color:#f85149}\n"
          ".kpi.warn .val{color:#e3b341}\n"
          ".kpi.ok .val{color:#3fb950}\n"
          ".kpi.info .val{color:#58a6ff}\n"
          "h2{color:#58a6ff;font-size:1.2rem;margin:24px 0 10px;"
              "border-bottom:1px solid #30363d;padding-bottom:6px}\n"
          "table{width:100%;border-collapse:collapse;font-size:.82rem;margin-bottom:24px}\n"
          "th{background:#161b22;color:#8b949e;padding:8px 10px;"
              "text-align:left;border-bottom:2px solid #30363d}\n"
          "td{padding:6px 10px;border-bottom:1px solid #21262d}\n"
          "tr:hover td{background:#161b22}\n"
          ".badge{display:inline-block;padding:2px 8px;border-radius:4px;"
              "font-size:.75rem;font-weight:600}\n"
          ".bd{background:#3d1a1a;color:#f85149;border:1px solid #f85149}\n"
          ".bw{background:#2d2208;color:#e3b341;border:1px solid #e3b341}\n"
          ".bo{background:#0d2a16;color:#3fb950;border:1px solid #3fb950}\n"
          ".foot{color:#8b949e;font-size:.78rem;margin-top:32px;"
              "border-top:1px solid #30363d;padding-top:12px}\n"
          "</style>\n</head>\n<body>\n"
          "<h1>&#128737; LiteGuard Security Report</h1>\n", f);
}

static void export_html_report(void) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    ensure_log_dir();

    ProcessInfo procs[1024]; int proc_n = get_procs(procs);
    FSEvent     lfs[MAX_FS_EVENTS]; int fs_n = get_fs(lfs);
    PermEntry   lperm[512]; int perm_n = get_perm(lperm);

    FILE *f = fopen(HTML_REPORT, "w");
    if (!f) {
        clear(); draw_border("LiteGuard :: HTML Export");
        attron(COLOR_PAIR(CLR_DANGER)|A_BOLD);
        mvprintw(rows/2,(cols-50)/2,"ERROR: Cannot write to %s", HTML_REPORT);
        attroff(COLOR_PAIR(CLR_DANGER)|A_BOLD);
        refresh(); getch(); return;
    }

    time_t now = time(NULL);
    char *ts = ctime(&now); ts[strlen(ts)-1] = '\0';

    int susp = 0; for (int i=0; i<proc_n; i++) if (procs[i].suspicious) susp++;
    int ap   = 0; for (int i=0; i<perm_n; i++) if (lperm[i].suid||lperm[i].world_writable) ap++;

    html_write_css(f);
    fprintf(f, "<div class=\"sub\">Generated: %s</div>\n", ts);
    fprintf(f,
        "<div class=\"kpi-row\">\n"
        "  <div class=\"kpi info\"><div class=\"val\">%d</div><div class=\"lbl\">Total Processes</div></div>\n"
        "  <div class=\"kpi danger\"><div class=\"val\">%d</div><div class=\"lbl\">Suspicious Processes</div></div>\n"
        "  <div class=\"kpi warn\"><div class=\"val\">%d</div><div class=\"lbl\">FS Events</div></div>\n"
        "  <div class=\"kpi %s\"><div class=\"val\">%d</div><div class=\"lbl\">Permission Alerts</div></div>\n"
        "</div>\n",
        proc_n, susp, fs_n, ap?"danger":"ok", ap);

    fputs("<h2>&#9881; Process Snapshot</h2>\n"
          "<table><tr><th>PID</th><th>Name</th><th>User</th><th>St</th>"
          "<th>CPU(s)</th><th>MEM(KB)</th><th>VIRT(KB)</th>"
          "<th>Threads</th><th>Started</th><th>FD</th><th>Status</th></tr>\n", f);
    for (int i = 0; i < proc_n; i++) {
        const char *badge = procs[i].suspicious
            ? "<span class=\"badge bd\">SUSPICIOUS</span>"
            : "<span class=\"badge bo\">OK</span>";
        fprintf(f,
            "<tr><td>%d</td><td>%s</td><td>%s</td><td>%c</td>"
            "<td>%.2f</td><td>%ld</td><td>%ld</td>"
            "<td>%d</td><td>%s</td><td>%d</td><td>%s</td></tr>\n",
            procs[i].pid, procs[i].name, procs[i].user, procs[i].state,
            procs[i].cpu, procs[i].mem_kb, procs[i].vmsize_kb,
            procs[i].threads, procs[i].start_time, procs[i].fd_count, badge);
    }
    fputs("</table>\n", f);

    fputs("<h2>&#128194; File System Events</h2>\n", f);
    if (!fs_n) {
        fputs("<p style=\"color:#8b949e\">No filesystem events captured.</p>\n", f);
    } else {
        fputs("<table><tr><th>Time</th><th>Event</th><th>Path</th><th>Status</th></tr>\n", f);
        for (int i = 0; i < fs_n; i++) {
            const char *badge = lfs[i].suspicious
                ? "<span class=\"badge bd\">ALERT</span>"
                : "<span class=\"badge bo\">OK</span>";
            fprintf(f, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
                lfs[i].timestamp, lfs[i].event_type, lfs[i].path, badge);
        }
        fputs("</table>\n", f);
    }

    fputs("<h2>&#128274; File Permission Audit</h2>\n"
          "<table><tr><th>Permissions</th><th>Owner</th>"
          "<th>SUID</th><th>SGID</th><th>World-Write</th><th>Path</th></tr>\n", f);
    for (int i = 0; i < perm_n; i++) {
        fprintf(f,
            "<tr><td style=\"font-family:monospace\">%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
            lperm[i].perm_str, lperm[i].owner,
            lperm[i].suid ? "<span class=\"badge bd\">YES</span>" : "<span class=\"badge bo\">no</span>",
            lperm[i].sgid ? "<span class=\"badge bw\">YES</span>" : "<span class=\"badge bo\">no</span>",
            lperm[i].world_writable ? "<span class=\"badge bd\">YES</span>" : "<span class=\"badge bo\">no</span>",
            lperm[i].path);
    }
    fputs("</table>\n", f);
    fprintf(f, "<div class=\"foot\">LiteGuard &mdash; %s</div>\n</body>\n</html>\n", ts);
    fclose(f);

    clear(); draw_border("LiteGuard :: HTML Export");
    getmaxyx(stdscr, rows, cols);
    attron(COLOR_PAIR(CLR_OK)|A_BOLD);
    mvprintw(rows/2-2,(cols-38)/2," HTML Report exported successfully! ");
    attroff(COLOR_PAIR(CLR_OK)|A_BOLD);
    attron(COLOR_PAIR(CLR_MENU));
    mvprintw(rows/2,  (cols-50)/2,"File: %s", HTML_REPORT);
    mvprintw(rows/2+1,(cols-50)/2,"Contains: %d processes, %d FS events, %d perm entries",
        proc_n, fs_n, perm_n);
    attroff(COLOR_PAIR(CLR_MENU));
    attron(COLOR_PAIR(CLR_WARN)); mvprintw(rows-2,2,"Press any key to return..."); attroff(COLOR_PAIR(CLR_WARN));
    refresh(); getch();
}

// ═══════════════════════════════════════════════════
//  MAIN MENU  (running flag — no goto, clean exit)
// ═══════════════════════════════════════════════════

static void show_menu(void) {
    static const char *opts[] = {
        "1. Display Highest CPU Consuming Processes",
        "2. List Suspicious Processes",
        "3. List All Processes & Details",
        "4. Log All Processes to File",
        "5. Live Dashboard  (auto-refresh)",
        "6. File System Events  (real-time inotify)",
        "7. Open File Descriptors",
        "8. File Permission Audit",
        "9. Export HTML Report",
        "0. Exit"
    };
    const int NOPTS = 10;
    int sel = 0, running = 1;

    while (running) {
        int rows, cols;
        getmaxyx(stdscr, rows, cols);
        clear();
        draw_border("LiteGuard :: OS-Based Antivirus Monitor");

        attron(COLOR_PAIR(CLR_MENU));
        const char *sub = "Real-time Process & File Security Monitor";
        mvprintw(2, (cols-(int)strlen(sub))/2, "%s", sub);
        attroff(COLOR_PAIR(CLR_MENU));

        attron(COLOR_PAIR(CLR_BORDER)); mvhline(3,1,ACS_HLINE,cols-2); attroff(COLOR_PAIR(CLR_BORDER));

        int ms = rows/2 - NOPTS;
        if (ms < 4) ms = 4;

        for (int i = 0; i < NOPTS; i++) {
            int mx = (cols - (int)strlen(opts[i])) / 2 - 2;
            if (i == sel) {
                attron(COLOR_PAIR(CLR_SELECT)|A_BOLD);
                mvprintw(ms + i*2, mx, " %s ", opts[i]);
                attroff(COLOR_PAIR(CLR_SELECT)|A_BOLD);
            } else {
                int cp = (i == NOPTS-1) ? CLR_DANGER : CLR_MENU;
                attron(COLOR_PAIR(cp));
                mvprintw(ms + i*2, mx, " %s ", opts[i]);
                attroff(COLOR_PAIR(cp));
            }
        }

        if (alert_active) {
            attron(COLOR_PAIR(CLR_DANGER)|A_BOLD|A_BLINK);
            mvprintw(rows-4, 2, "!! %-*s", cols-6, alert_msg);
            attroff(COLOR_PAIR(CLR_DANGER)|A_BOLD|A_BLINK);
        }

        attron(COLOR_PAIR(CLR_OK));
        mvprintw(rows-3, 2, "Daemon Active | Processes: %d | Log: %s",
                 shared_count, LOG_FILE);
        attroff(COLOR_PAIR(CLR_OK));
        refresh();

        int ch = getch();
        switch (ch) {
            case KEY_UP:   sel = (sel - 1 + NOPTS) % NOPTS; break;
            case KEY_DOWN: sel = (sel + 1) % NOPTS;         break;
            case '\n': case '\r':
                switch (sel) {
                    case 0: show_top_cpu();        break;
                    case 1: show_suspicious();     break;
                    case 2: show_all_processes();  break;
                    case 3: log_all_processes();   break;
                    case 4: show_live_dashboard(); break;
                    case 5: show_fs_events();      break;
                    case 6: show_fd_view();        break;
                    case 7: show_perm_audit();     break;
                    case 8: export_html_report();  break;
                    case 9: running = 0;           break;
                }
                break;
            case '1': show_top_cpu();        break;
            case '2': show_suspicious();     break;
            case '3': show_all_processes();  break;
            case '4': log_all_processes();   break;
            case '5': show_live_dashboard(); break;
            case '6': show_fs_events();      break;
            case '7': show_fd_view();        break;
            case '8': show_perm_audit();     break;
            case '9': export_html_report();  break;
            case '0': case 'q': case 'Q': running = 0; break;
        }
    }
}

// ═══════════════════════════════════════════════════
//  ENTRY POINT
// ═══════════════════════════════════════════════════

int main(void) {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);

    if (!has_colors()) {
        endwin();
        printf("Terminal does not support colors.\n");
        return 1;
    }

    init_colors();

    pthread_t t_scan, t_fs, t_perm;
    pthread_create(&t_scan, NULL, scanner_thread,    NULL);
    pthread_create(&t_fs,   NULL, fs_monitor_thread, NULL);
    pthread_create(&t_perm, NULL, perm_audit_thread, NULL);

    show_loader();
    show_menu();   // blocks until user exits

    // Clean shutdown
    keep_running = 0;
    if (g_ifd >= 0) { close(g_ifd); g_ifd = -1; }  // unblocks fs_monitor_thread

    pthread_join(t_scan, NULL);
    pthread_join(t_fs,   NULL);
    pthread_join(t_perm, NULL);

    pthread_mutex_destroy(&proc_lock);
    pthread_mutex_destroy(&fs_lock);
    pthread_mutex_destroy(&perm_lock);

    endwin();
    return 0;
}
