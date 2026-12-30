/* test_server.c - drives the real HTTP server over real sockets, in one
 * thread: the client and server take turns. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "check.h"
#include "sentinel/server.h"

#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Socket;
#define poll WSAPoll
#define close_socket closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Socket;
#define close_socket close
#endif

static Engine g_engine;
static Server *g_server;

/* The tests/www folder next to this source file. */
static const char *www_dir(void) {
    static char dir[1024];
    size_t folder = strlen(__FILE__);
    while (folder && __FILE__[folder - 1] != '/' && __FILE__[folder - 1] != '\\') --folder;
    snprintf(dir, sizeof dir, "%.*swww", (int)folder, __FILE__);
    return dir;
}

static bool start(const char *web_dir) {
    char error[200] = "";
    engine_init(&g_engine);
    g_server = server_open(&g_engine, "127.0.0.1", 0, web_dir, error, sizeof error);
    CHECK(g_server != NULL);
    if (!g_server) engine_free(&g_engine);
    return g_server != NULL;
}

static void stop(void) {
    server_close(g_server);
    engine_free(&g_engine);
}

static Socket open_client(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)server_port(g_server))};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    Socket s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(s, (struct sockaddr *)&a, sizeof a) == 0);
    return s;
}

static void send_text(Socket s, const char *text, size_t n) {
    while (n) {
        int part = n > 4096 ? 4096 : (int)n;
        CHECK(send(s, text, part, 0) == part);
        text += part;
        n -= (size_t)part;
        server_poll(g_server, 0);
    }
}

/* Reads until the server closes its side (or 5 seconds pass). */
static void receive(Socket s, StrBuf *reply) {
    double limit = now_micros() + 5e6;
    char chunk[16384];
    sb_puts(reply, "");
    while (now_micros() < limit) {
        server_poll(g_server, 1);
        struct pollfd p = {.fd = s, .events = POLLIN};
        if (poll(&p, 1, 0) <= 0) continue;
        long long n = recv(s, chunk, sizeof chunk, 0);
        if (n <= 0) return;
        sb_write(reply, chunk, (size_t)n);
    }
    bool finished = false;
    CHECK(finished);
}

/* One exchange. Returns the status; *body (may be NULL) is freed with x_free. */
static int exchange(const char *request, char **body) {
    StrBuf reply = {0};
    int status = 0;
    Socket s = open_client();
    send_text(s, request, strlen(request));
    receive(s, &reply);
    close_socket(s);
    CHECK(sscanf(reply.data, "HTTP/1.1 %d", &status) == 1);
    const char *start_of_body = strstr(reply.data, "\r\n\r\n");
    CHECK(start_of_body != NULL);
    if (body) *body = x_strdup(start_of_body ? start_of_body + 4 : "");
    sb_free(&reply);
    return status;
}

static int get(const char *target, char **body) {
    char *request = x_strf("GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", target);
    int status = exchange(request, body);
    x_free(request);
    return status;
}

/* POSTs JSON; the parsed reply is stored in *reply (may be NULL). */
static int post(const char *cmd, const char *json, Json **reply) {
    char *body, error[160];
    char *request = x_strf("POST /api/%s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n%s", cmd, strlen(json), json);
    int status = exchange(request, &body);
    Json *parsed = json_parse(body, error, sizeof error);
    CHECK(parsed != NULL);
    if (reply) *reply = parsed;
    else json_free(parsed);
    x_free(body);
    x_free(request);
    return status;
}

/* =================================================================== tests */
static void server_api(void) {
    Json *r;
    char *body;
    if (!start(NULL)) return;
    CHECK(get("/api/health", &body) == 200 && strstr(body, "\"ok\":true"));
    x_free(body);
    CHECK(post("investigate", "", &r) == 200); /* large reply, no arguments */
    CHECK(json_get_bool(r, "ok", false) && json_has(r, "micros"));
    CHECK(json_get(json_get(r, "result"), "paths")->len >= 4);
    json_free(r);
    CHECK(post("device", "{\"id\":\"NOPE\"}", &r) == 400);
    CHECK(!json_get_bool(r, "ok", true) && strstr(json_get_str(r, "error", ""), "no device"));
    json_free(r);
    CHECK(get("/api/search?prefix=db%2D&limit=3", &body) == 200 && strstr(body, "DB-CUST-01"));
    x_free(body);
    CHECK(get("/api/ask?question=who+can+reach+DB-CUST-01", &body) == 200 && strstr(body, "\"reachers\""));
    x_free(body);
    stop();
}

static void server_rejects_bad_requests(void) {
    Json *r;
    if (!start(NULL)) return;
    CHECK(post("rm-rf", "{}", &r) == 404);
    CHECK(strcmp(json_get_str(r, "error", ""), "Unknown API command 'rm-rf'") == 0);
    json_free(r);
    CHECK(post("device", "{not json", NULL) == 400);
    CHECK(exchange("DELETE /api/device HTTP/1.1\r\n\r\n", NULL) == 405);
    CHECK(exchange("nonsense\r\n\r\n", NULL) == 400);
    CHECK(exchange("GET /api/ping HTTP/1.1\r\nno colon\r\n\r\n", NULL) == 400);
    CHECK(get("/api/device?id=a%00b", NULL) == 400);
    CHECK(exchange("POST /api/ping HTTP/1.1\r\nContent-Length: -5\r\n\r\n", NULL) == 400);
    CHECK(exchange("POST /api/ping HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", NULL) == 400);
    CHECK(exchange("POST /api/ping HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n", NULL) == 413);
    CHECK(exchange("POST /api/ping HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", NULL) == 501);
    char *huge = x_malloc(40001);
    memset(huge, 'a', 40000);
    huge[40000] = '\0';
    huge[0] = '/';
    char *request = x_strf("GET %s", huge);
    CHECK(exchange(request, NULL) == 431);
    x_free(request);
    x_free(huge);
    CHECK(post("ping", "{}", NULL) == 200); /* still alive */
    stop();
}

static void server_handles_split_and_parallel_requests(void) {
    static const char part1[] = "POST /api/device HTTP/1.1\r\nContent-Le", part2[] = "ngth: 14\r\n\r\n{\"id\":\"",
                      part3[] = "DC-01\"}";
    StrBuf reply = {0};
    if (!start(NULL)) return;
    Socket idle = open_client(), slow = open_client(); /* browsers open spare connections */
    send_text(slow, part1, sizeof part1 - 1);
    for (int i = 0; i < 5; ++i) server_poll(g_server, 1);
    CHECK(post("ping", "{}", NULL) == 200); /* not held up by the others */
    send_text(slow, part2, sizeof part2 - 1);
    for (int i = 0; i < 5; ++i) server_poll(g_server, 1);
    send_text(slow, part3, sizeof part3 - 1);
    receive(slow, &reply);
    CHECK(strncmp(reply.data, "HTTP/1.1 200", 12) == 0 && strstr(reply.data, "Primary domain controller"));
    sb_free(&reply);
    close_socket(slow);
    /* A client that vanishes before reading its answer. */
    Socket gone = open_client();
    send_text(gone, "GET /api/topology HTTP/1.1\r\n\r\n", 30);
    close_socket(gone);
    /* A 200 KB body arrives in many pieces. */
    size_t n = 200000;
    char *big = x_malloc(n + 1);
    memset(big, ' ', n);
    memcpy(big, "{\"id\":\"DC-01\"}", 14);
    big[n] = '\0';
    CHECK(post("device", big, NULL) == 200);
    x_free(big);
    close_socket(idle);
    stop();
}

static void server_static_files(void) {
    static const char *const attacks[] = {"/../test_main.c", "/%2e%2e/test_main.c", "/..%5ctest_main.c", "/..\\test_main.c",
                                          "//etc/passwd", "/C:/Windows/win.ini", "/app.js::$DATA", "/some/ui/route", "/"};
    char *body;
    if (!start(www_dir())) return;
    CHECK(get("/app.js?v=1", &body) == 200 && strstr(body, "export const fixture"));
    x_free(body);
    for (size_t i = 0; i < sizeof attacks / sizeof *attacks; ++i) { /* anything else gets the start page */
        CHECK(get(attacks[i], &body) == 200 && strstr(body, "<title>fixture</title>"));
        x_free(body);
    }
    CHECK(exchange("HEAD /app.js HTTP/1.1\r\n\r\n", &body) == 200 && !*body);
    x_free(body);
    CHECK(exchange("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", NULL) == 405);
    stop();
    if (!start(NULL)) return;
    CHECK(get("/", &body) == 404 && strstr(body, "Frontend not built"));
    x_free(body);
    stop();
}

static void server_reports_a_port_in_use(void) {
    char error[200] = "";
    if (!start(NULL)) return;
    CHECK(!server_open(&g_engine, "127.0.0.1", server_port(g_server), NULL, error, sizeof error));
    CHECK(strstr(error, "cannot listen on 127.0.0.1"));
    stop();
}

void server_tests(void) {
    RUN(server_api);
    RUN(server_rejects_bad_requests);
    RUN(server_handles_split_and_parallel_requests);
    RUN(server_static_files);
    RUN(server_reports_a_port_in_use);
}
