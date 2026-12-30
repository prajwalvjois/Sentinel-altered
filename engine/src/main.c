/* main.c - the sentinel_engine program.
 *
 *   sentinel_engine --serve [port]   web UI and JSON API (default port 8787)
 *   sentinel_engine --demo           print a short scenario A walkthrough
 *   sentinel_engine                  JSON lines over stdin/stdout, for scripts:
 *
 *     request : {"id": 7, "cmd": "investigate", "args": {"source": "WS-FIN-01"}}
 *     response: {"id": 7, "ok": true, "result": {...}, "micros": 812}
 *     error   : {"id": 7, "ok": false, "error": "no device matches 'X'", ...} */
#include "sentinel/server.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===================================================================== demo */
static int run_demo(void) {
    Engine e;
    engine_init(&e);
    Json *inv = engine_handle(&e, "investigate", NULL);
    if (!inv) {
        fprintf(stderr, "%s\n", e.error);
        engine_free(&e);
        return 1;
    }
    const Json *story = json_get(inv, "narrative"), *queue = json_get(inv, "queue");
    printf("SENTINEL demo - scenario A (simulated compromise of WS-FIN-01)\n\n");
    for (int i = 0; i < story->len; ++i) printf("  - %s\n", json_at(story, i)->string);
    printf("\nInvestigation queue (min-heap extract order):\n");
    for (int i = 0; i < queue->len; ++i) {
        const Json *q = json_at(queue, i), *risk = json_get(q, "risk");
        printf("  %2d. %-16s risk %5.1f  %s\n", json_get_int(q, "rank", 0), json_get_str(q, "id", ""),
               json_get_num(risk, "score", 0), json_get_str(risk, "action", ""));
    }
    json_free(inv);
    engine_free(&e);
    return 0;
}

/* ============================================================ line protocol */
/* Reads one line without its line ending. False at the end of the input. */
static bool read_line(StrBuf *line) {
    int c;
    line->len = 0;
    sb_puts(line, "");
    while ((c = getchar()) != EOF && c != '\n') sb_putc(line, (char)c);
    if (c == EOF && !line->len) return false;
    if (line->len && line->data[line->len - 1] == '\r') line->data[--line->len] = '\0';
    return true;
}

static int run_protocol(void) {
    Engine e;
    StrBuf line = {0};
    engine_init(&e);
    puts("{\"ready\":true,\"engine\":\"sentinel\",\"version\":\"1.0.0\"}");
    fflush(stdout);
    while (read_line(&line)) {
        if (!line.len) continue;
        char error[160] = "unexpected NUL byte";
        Json *request = strlen(line.data) == line.len ? json_parse(line.data, error, sizeof error) : NULL;
        const char *cmd = json_get_str(request, "cmd", "");
        if (strcmp(cmd, "quit") == 0) {
            json_free(request);
            break;
        }
        Json *reply;
        if (request) {
            reply = engine_reply(&e, cmd, json_get(request, "args"));
            json_set(reply, "id", json_clone(json_get(request, "id")));
        } else {
            reply = json_object();
            json_set_bool(reply, "ok", false);
            json_set_str(reply, "error", error);
            json_set_num(reply, "micros", 0);
        }
        char *text = json_dump(reply);
        puts(text);
        fflush(stdout);
        x_free(text);
        json_free(reply);
        json_free(request);
    }
    sb_free(&line);
    engine_free(&e);
    return 0;
}

/* =================================================================== server */
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int number) {
    (void)number;
    g_stop = 1;
}

static bool has_ui(const char *dir) {
    char *index = x_strf("%s/index.html", dir);
    FILE *f = fopen(index, "rb");
    x_free(index);
    if (f) fclose(f);
    return f != NULL;
}

/* The built UI: web/dist here, or in the project this program was built in
 * (engine/build/sentinel_engine). NULL if there is none. */
static char *find_web_dir(const char *program) {
    if (has_ui("web/dist")) return x_strdup("web/dist");
    size_t folder = strlen(program);
    while (folder && program[folder - 1] != '/' && program[folder - 1] != '\\') --folder;
    char *dir = x_strf("%.*s../../web/dist", (int)folder, program);
    if (has_ui(dir)) return dir;
    x_free(dir);
    return NULL;
}

/* A port number, or -1. */
static int parse_port(const char *text) {
    char *end;
    long port = strtol(text, &end, 10);
    return end == text || *end || port < 0 || port > 65535 ? -1 : (int)port;
}

static int run_server(const char *program, const char *port_text) {
    const char *host = getenv("HOST"), *env_port = getenv("PORT");
    if (!host || !*host) host = "127.0.0.1"; /* this computer only */
    if (!port_text) port_text = env_port && *env_port ? env_port : "8787";
    int port = parse_port(port_text);
    if (port < 0) {
        fprintf(stderr, "'%s' is not a port number (0 to 65535)\n", port_text);
        return 2;
    }
    Engine e;
    char error[200];
    engine_init(&e);
    char *web_dir = find_web_dir(program);
    Server *server = server_open(&e, host, port, web_dir, error, sizeof error);
    if (server) {
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        printf("Sentinel listening on http://%s:%d  (Ctrl+C to stop)\n", host, server_port(server));
        if (!web_dir) printf("The web UI is not built: run \"npm run build\" in web/. The API works without it.\n");
        fflush(stdout);
        while (!g_stop) server_poll(server, 500);
        server_close(server);
    } else {
        fprintf(stderr, "Sentinel: %s\n", error);
    }
    x_free(web_dir);
    engine_free(&e);
    return server ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 1) return run_protocol();
    if (argc == 2 && strcmp(argv[1], "--demo") == 0) return run_demo();
    if (argc <= 3 && strcmp(argv[1], "--serve") == 0) return run_server(argv[0], argc == 3 ? argv[2] : NULL);
    fprintf(stderr, "usage: sentinel_engine [--serve [port] | --demo]\n");
    return 2;
}
