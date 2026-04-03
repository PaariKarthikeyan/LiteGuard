// gui.c
#include <gtk/gtk.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>

#define LOG_FILE       "/var/log/liteguard.log"
#define QUARANTINE_DIR "/var/liteguard/quarantine"

// Global widgets
GtkWidget *log_textview;
GtkWidget *status_label;
GtkWidget *scan_count_label;
GtkWidget *threat_count_label;
GtkWidget *quarantine_list;

// ── Helpers ──────────────────────────────────────────

void refresh_log(GtkWidget *widget, gpointer data) {
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(log_textview));
    gtk_text_buffer_set_text(buf, "", -1);

    FILE *f = fopen(LOG_FILE, "r");
    if (!f) {
        gtk_text_buffer_set_text(buf, "Log file not found. Run LiteGuard as sudo.", -1);
        return;
    }

    char line[512];
    int scans = 0, threats = 0;
    GString *content = g_string_new("");

    while (fgets(line, sizeof(line), f)) {
        g_string_append(content, line);
        if (strstr(line, "[SCAN]"))    scans++;
        if (strstr(line, "[THREAT]"))  threats++;
    }
    fclose(f);

    gtk_text_buffer_set_text(buf, content->str, -1);
    g_string_free(content, TRUE);

    char tmp[64];
    snprintf(tmp, sizeof(tmp), "Files Scanned: %d", scans);
    gtk_label_set_text(GTK_LABEL(scan_count_label), tmp);
    snprintf(tmp, sizeof(tmp), "Threats Found: %d", threats);
    gtk_label_set_text(GTK_LABEL(threat_count_label), tmp);
}

void refresh_quarantine(GtkWidget *widget, gpointer data) {
    // Clear existing list
    GList *children = gtk_container_get_children(GTK_CONTAINER(quarantine_list));
    for (GList *iter = children; iter != NULL; iter = iter->next)
        gtk_widget_destroy(GTK_WIDGET(iter->data));
    g_list_free(children);

    DIR *d = opendir(QUARANTINE_DIR);
    if (!d) return;

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (entry->d_name[0] == '.') continue;

        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
        GtkWidget *lbl = gtk_label_new(entry->d_name);
        gtk_box_pack_start(GTK_BOX(row), lbl, TRUE, TRUE, 5);
        gtk_container_add(GTK_CONTAINER(quarantine_list), row);
    }
    closedir(d);
    gtk_widget_show_all(quarantine_list);
}

void start_daemon(GtkWidget *widget, gpointer data) {
    int ret = system("pkexec /root/liteguard/liteguard &");
    (void)ret;
    gtk_label_set_markup(GTK_LABEL(status_label), "<span foreground='green'>● Running</span>");
}

void stop_daemon(GtkWidget *widget, gpointer data) {
    int ret = system("pkexec killall liteguard");
    (void)ret;
    gtk_label_set_markup(GTK_LABEL(status_label), "<span foreground='red'>● Stopped</span>");
}

void clear_log(GtkWidget *widget, gpointer data) {
    int ret = system("pkexec truncate -s 0 /var/log/liteguard.log");
    (void)ret;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(log_textview));
    gtk_text_buffer_set_text(buf, "", -1);
}

// ── Auto-refresh every 3 seconds ─────────────────────

gboolean auto_refresh(gpointer data) {
    refresh_log(NULL, NULL);
    refresh_quarantine(NULL, NULL);
    return G_SOURCE_CONTINUE;
}

// ── Build UI ──────────────────────────────────────────

static void activate(GtkApplication *app, gpointer user_data) {
    // Main window
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "🛡 LiteGuard Antivirus");
    gtk_window_set_default_size(GTK_WINDOW(window), 800, 600);

    GtkWidget *main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_set_border_width(GTK_CONTAINER(main_box), 10);
    gtk_container_add(GTK_CONTAINER(window), main_box);

    // ── Header ──
    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title), "<b><big>🛡 LiteGuard</big></b>");
    gtk_box_pack_start(GTK_BOX(header), title, FALSE, FALSE, 5);

    status_label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(status_label), "<span foreground='gray'>● Unknown</span>");
    gtk_box_pack_start(GTK_BOX(header), status_label, FALSE, FALSE, 10);

    gtk_box_pack_start(GTK_BOX(main_box), header, FALSE, FALSE, 0);

    // ── Stats Row ──
    GtkWidget *stats_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 20);
    scan_count_label   = gtk_label_new("Files Scanned: 0");
    threat_count_label = gtk_label_new("Threats Found: 0");
    gtk_box_pack_start(GTK_BOX(stats_box), scan_count_label,   FALSE, FALSE, 5);
    gtk_box_pack_start(GTK_BOX(stats_box), threat_count_label, FALSE, FALSE, 5);
    gtk_box_pack_start(GTK_BOX(main_box), stats_box, FALSE, FALSE, 0);

    // ── Buttons ──
    GtkWidget *btn_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);

    GtkWidget *btn_start   = gtk_button_new_with_label("▶ Start Daemon");
    GtkWidget *btn_stop    = gtk_button_new_with_label("■ Stop Daemon");
    GtkWidget *btn_refresh = gtk_button_new_with_label("↻ Refresh");
    GtkWidget *btn_clear   = gtk_button_new_with_label("🗑 Clear Log");

    g_signal_connect(btn_start,   "clicked", G_CALLBACK(start_daemon),    NULL);
    g_signal_connect(btn_stop,    "clicked", G_CALLBACK(stop_daemon),     NULL);
    g_signal_connect(btn_refresh, "clicked", G_CALLBACK(refresh_log),     NULL);
    g_signal_connect(btn_clear,   "clicked", G_CALLBACK(clear_log),       NULL);

    gtk_box_pack_start(GTK_BOX(btn_box), btn_start,   FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_stop,    FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_refresh, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_clear,   FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main_box), btn_box, FALSE, FALSE, 0);

    // ── Separator ──
    gtk_box_pack_start(GTK_BOX(main_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 4);

    // ── Log Viewer ──
    GtkWidget *log_label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(log_label), "<b>Live Log</b>");
    gtk_widget_set_halign(log_label, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(main_box), log_label, FALSE, FALSE, 0);

    log_textview = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(log_textview), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(log_textview), TRUE);

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(scroll), 250);
    gtk_container_add(GTK_CONTAINER(scroll), log_textview);
    gtk_box_pack_start(GTK_BOX(main_box), scroll, TRUE, TRUE, 0);

    // ── Quarantine Panel ──
    gtk_box_pack_start(GTK_BOX(main_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 4);

    GtkWidget *q_label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(q_label), "<b>Quarantined Files</b>");
    gtk_widget_set_halign(q_label, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(main_box), q_label, FALSE, FALSE, 0);

    quarantine_list = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *q_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(q_scroll), 100);
    gtk_container_add(GTK_CONTAINER(q_scroll), quarantine_list);
    gtk_box_pack_start(GTK_BOX(main_box), q_scroll, FALSE, FALSE, 0);

    // Auto-refresh every 3 seconds
    g_timeout_add_seconds(3, auto_refresh, NULL);

    refresh_log(NULL, NULL);
    refresh_quarantine(NULL, NULL);

    gtk_widget_show_all(window);
}

int main(int argc, char **argv) {
    GtkApplication *app = gtk_application_new("com.liteguard.ui", G_APPLICATION_FLAGS_NONE);
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
