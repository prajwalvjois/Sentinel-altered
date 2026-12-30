/* server.c - see server.h. Works with Windows sockets and POSIX sockets. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "sentinel/server.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Socket;
typedef int SockLen;
#define NO_SOCKET INVALID_SOCKET
#define poll WSAPoll
#define close_socket closesocket
#define SHUT_WR SD_SEND
#define REUSE_OPTION SO_EXCLUSIVEADDRUSE /* Windows' SO_REUSEADDR would let two servers share the port */
static bool would_block(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
static bool set_non_blocking(Socket s) {
    u_long on = 1;
    return ioctlsocket(s, FIONBIO, &on) == 0;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Socket;
typedef socklen_t SockLen;
#define NO_SOCKET (-1)
#define close_socket close
#define REUSE_OPTION SO_REUSEADDR
static bool would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
static bool set_non_blocking(Socket s) {
    int flags = fcntl(s, F_GETFL, 0);
    return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

#define MAX_CLIENTS 64
#define MAX_HEADERS 16384
#define MAX_BODY 1000000
#define IDLE_SECONDS 15  /* without progress on a request or response */
#define DRAIN_SECONDS 2  /* for the client to close after our response */

typedef enum {
    READING, /* collecting the request */
    WRITING, /* sending the response */
    DRAINING /* response sent; discarding input so that closing cannot cut it off */
} ClientState;

typedef struct {
    Socket socket;
    ClientState state;
    double deadline; /* closed when now_micros() passes this */
    StrBuf in, out;
    size_t sent;
    /* Filled once the headers are complete. */
    char method[8];
    char *target;
    size_t body_start; /* 0 until then */
    size_t body_length;
} Client;

struct Server {
    Engine *engine;
    const char *web_dir;
    Socket listener;
    int port;
    Client clients[MAX_CLIENTS];
    int client_count;
};

/* ================================================================ responses */
static const char *status_text(int status) {
    switch (status) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Content Too Large";
        case 431: return "Request Header Fields Too Large";
        default: return "Not Implemented";
    }
}

static void respond(Client *c, int status, const char *type, const char *extra_headers, const char *body, size_t length) {
    sb_printf(&c->out, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n%sConnection: close\r\n\r\n", status,
              status_text(status), type, length, extra_headers);
    if (strcmp(c->method, "HEAD") != 0) sb_write(&c->out, body, length);
    c->state = WRITING;
}

/* Takes ownership of reply. */
static void respond_json(Client *c, int status, Json *reply) {
    char *text = json_dump(reply);
    respond(c, status, "application/json", "Cache-Control: no-store\r\n", text, strlen(text));
    x_free(text);
    json_free(reply);
}

static void respond_error(Client *c, int status, const char *message) {
    Json *reply = json_object();
    json_set_bool(reply, "ok", false);
    json_set_str(reply, "error", message);
    respond_json(c, status, reply);
}

/* ============================================================= URL decoding */
static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes %XX (and '+' in a query). A malformed escape stays as it is. NULL if
 * the text contains an encoded NUL; otherwise free with x_free. */
static char *url_decode(const char *s, size_t n, bool query) {
    char *out = x_malloc(n + 1);
    size_t len = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        if (c == '%' && i + 2 < n && hex_value(s[i + 1]) >= 0 && hex_value(s[i + 2]) >= 0) {
            c = (char)(hex_value(s[i + 1]) * 16 + hex_value(s[i + 2]));
            i += 2;
            if (!c) {
                x_free(out);
                return NULL;
            }
        } else if (c == '+' && query) {
            c = ' ';
        }
        out[len++] = c;
    }
    out[len] = '\0';
    return out;
}

/* "a=1&b=two" as an object of strings, or NULL if it contains a NUL. */
static Json *parse_query(const char *query) {
    Json *args = json_object();
    while (*query) {
        size_t n = strcspn(query, "&"), name = strcspn(query, "=&");
        if (n) {
            char *key = url_decode(query, name, true);
            char *value = name < n ? url_decode(query + name + 1, n - name - 1, true) : x_strdup("");
            if (key && value) json_set_str(args, key, value);
            bool ok = key && value;
            x_free(key);
            x_free(value);
            if (!ok) {
                json_free(args);
                return NULL;
            }
        }
        query += n + (query[n] == '&');
    }
    return args;
}

/* ============================================================= static files */
static const char *mime_type(const char *path) {
    static const char *const types[][2] = {
        {".html", "text/html; charset=utf-8"}, {".js", "text/javascript"}, {".css", "text/css"},
        {".svg", "image/svg+xml"},             {".json", "application/json"}, {".woff2", "font/woff2"},
        {".png", "image/png"},                 {".ico", "image/x-icon"},
    };
    const char *dot = strrchr(path, '.');
    for (size_t i = 0; dot && i < sizeof types / sizeof *types; ++i)
        if (strcmp(dot, types[i][0]) == 0) return types[i][1];
    return "application/octet-stream";
}

/* Only plain relative names: no "..", hidden files, drive letters, backslashes
 * or anything else that could lead outside the web folder. */
static bool safe_path(const char *path) {
    if (*path != '/') return false;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' ? (p[1] == '.' || p[1] == '/') : !isalnum((unsigned char)*p) && !strchr("-_.", *p)) return false;
    }
    return true;
}

static bool read_file(const char *path, StrBuf *out) {
    struct stat info;
    if (stat(path, &info) != 0 || (info.st_mode & S_IFMT) != S_IFREG) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char chunk[16384];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) sb_write(out, chunk, n);
    bool ok = !ferror(f);
    fclose(f);
    return ok;
}

static void serve_static(const Server *s, Client *c, const char *path) {
    if (strcmp(c->method, "GET") != 0 && strcmp(c->method, "HEAD") != 0) {
        respond_error(c, 405, "Use GET or POST");
        return;
    }
    StrBuf body = {0};
    char *file = x_strf("%s%s", s->web_dir ? s->web_dir : "", path);
    bool found = s->web_dir && safe_path(path) && read_file(file, &body);
    if (!found && s->web_dir) { /* the UI does its own routing */
        x_free(file);
        file = x_strf("%s/index.html", s->web_dir);
        body.len = 0;
        found = read_file(file, &body);
    }
    if (found) {
        respond(c, 200, mime_type(file), "", body.data ? body.data : "", body.len);
    } else {
        static const char message[] = "Frontend not built. Run \"npm run build\" in web/ or use the Vite dev server.";
        respond(c, 404, "text/plain", "", message, sizeof message - 1);
    }
    x_free(file);
    sb_free(&body);
}

/* ====================================================================== API */
static bool is_blank(const char *s) { return s[strspn(s, " \t\r\n")] == '\0'; }

static void serve_api(Server *s, Client *c, const char *cmd, const char *query) {
    if (strcmp(cmd, "health") == 0) {
        Json *reply = json_object();
        json_set_bool(reply, "ok", true);
        json_set_str(reply, "engine", "sentinel");
        json_set(reply, "reply", engine_reply(s->engine, "ping", NULL));
        respond_json(c, 200, reply);
        return;
    }
    if (!engine_has_command(cmd)) {
        char *message = x_strf("Unknown API command '%s'", cmd);
        respond_error(c, 404, message);
        x_free(message);
        return;
    }
    Json *args = NULL;
    if (strcmp(c->method, "POST") == 0) {
        const char *body = c->in.data + c->body_start;
        char error[160];
        bool has_nul = memchr(body, '\0', c->body_length) != NULL;
        if (has_nul || (!is_blank(body) && !(args = json_parse(body, error, sizeof error)))) {
            respond_error(c, 400, "Request body is not valid JSON");
            return;
        }
    } else if (strcmp(c->method, "GET") == 0) {
        if (!(args = parse_query(query))) {
            respond_error(c, 400, "Malformed query string");
            return;
        }
    } else {
        respond_error(c, 405, "Use GET or POST");
        return;
    }
    Json *reply = engine_reply(s->engine, cmd, args);
    json_free(args);
    respond_json(c, json_get_bool(reply, "ok", false) ? 200 : 400, reply);
}

static void handle_request(Server *s, Client *c) {
    c->in.data[c->body_start + c->body_length] = '\0'; /* ignore anything after the body */
    char *target = c->target;
    target[strcspn(target, "#")] = '\0';
    size_t path_length = strcspn(target, "?");
    const char *query = target[path_length] ? target + path_length + 1 : "";
    char *path = url_decode(target, path_length, false);
    if (!path) respond_error(c, 400, "Malformed URL");
    else if (strncmp(path, "/api/", 5) == 0) serve_api(s, c, path + 5, query);
    else serve_static(s, c, path);
    x_free(path);
}

/* ========================================================== request parsing */
static bool same_name(const char *s, size_t n, const char *lower) {
    if (strlen(lower) != n) return false;
    for (size_t i = 0; i < n; ++i)
        if (tolower((unsigned char)s[i]) != lower[i]) return false;
    return true;
}

/* Digits only. Values above MAX_BODY come back as MAX_BODY + 1. False if it is
 * not a number. */
static bool parse_length(const char *s, size_t n, size_t *out) {
    size_t value = 0;
    if (!n) return false;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        value = value * 10 + (size_t)(s[i] - '0');
        if (value > MAX_BODY) value = MAX_BODY + 1;
    }
    *out = value;
    return true;
}

/* "GET /path HTTP/1.1", without the line ending. */
static bool parse_request_line(Client *c, const char *line, size_t n) {
    const char *end = line + n, *space = memchr(line, ' ', n);
    if (!space || space == line || (size_t)(space - line) >= sizeof c->method) return false;
    const char *target = space + 1, *target_end = memchr(target, ' ', (size_t)(end - target));
    if (!target_end || *target != '/' || end - target_end != 9 || memcmp(target_end + 1, "HTTP/1.", 7) != 0) return false;
    memcpy(c->method, line, (size_t)(space - line));
    c->target = x_strf("%.*s", (int)(target_end - target), target);
    return true;
}

/* Parses the headers in in[0 .. end). Returns 0, or the status to reject with. */
static int parse_headers(Client *c, size_t end) {
    const char *line = c->in.data, *stop = c->in.data + end;
    if (memchr(line, '\0', end)) return 400;
    const char *eol = strstr(line, "\r\n");
    if (!parse_request_line(c, line, (size_t)(eol - line))) return 400;
    bool has_length = false, expects_continue = false;
    for (line = eol + 2; line < stop; line = eol + 2) {
        eol = strstr(line, "\r\n");
        const char *colon = memchr(line, ':', (size_t)(eol - line));
        if (!colon || colon == line || isspace((unsigned char)colon[-1]) || isspace((unsigned char)*line)) return 400;
        const char *value = colon + 1, *value_end = eol;
        while (value < value_end && (*value == ' ' || *value == '\t')) ++value;
        while (value_end > value && (value_end[-1] == ' ' || value_end[-1] == '\t')) --value_end;
        size_t name_length = (size_t)(colon - line), length;
        if (same_name(line, name_length, "transfer-encoding")) return 501;
        if (same_name(line, name_length, "expect")) expects_continue = true;
        if (!same_name(line, name_length, "content-length")) continue;
        if (!parse_length(value, (size_t)(value_end - value), &length)) return 400;
        if (has_length && length != c->body_length) return 400;
        has_length = true;
        c->body_length = length;
    }
    if (c->body_length > MAX_BODY) return 413;
    c->body_start = end + 2;
    if (expects_continue && c->in.len < c->body_start + c->body_length) {
        static const char go_on[] = "HTTP/1.1 100 Continue\r\n\r\n";
        /* Best effort: the client sends the body after a short wait anyway. */
        send(c->socket, go_on, (int)(sizeof go_on - 1), 0);
    }
    return 0;
}

/* Called after new input: answers as soon as the request is complete. */
static void process_input(Server *s, Client *c) {
    if (!c->body_start) {
        const char *end = strstr(c->in.data, "\r\n\r\n"); /* stops at a NUL, which is not valid anyway */
        if (!end) {
            if (memchr(c->in.data, '\0', c->in.len)) respond_error(c, 400, "Malformed HTTP request");
            else if (c->in.len > MAX_HEADERS) respond_error(c, 431, "Request headers too large");
            return;
        }
        int status = parse_headers(c, (size_t)(end - c->in.data) + 2);
        if (status) {
            respond_error(c, status, status == 413   ? "Request body too large"
                                     : status == 501 ? "Chunked request bodies are not supported"
                                                     : "Malformed HTTP request");
            return;
        }
    }
    if (c->in.len >= c->body_start + c->body_length) handle_request(s, c);
}

/* ============================================================== connections */
static void set_deadline(Client *c, int seconds) { c->deadline = now_micros() + seconds * 1e6; }

static void close_client(Server *s, int i) {
    Client *c = &s->clients[i];
    close_socket(c->socket);
    sb_free(&c->in);
    sb_free(&c->out);
    x_free(c->target);
    *c = s->clients[--s->client_count];
}

static void accept_client(Server *s) {
    Socket socket = accept(s->listener, NULL, NULL);
    if (socket == NO_SOCKET) return;
    if (!set_non_blocking(socket)) {
        close_socket(socket);
        return;
    }
    Client *c = &s->clients[s->client_count++];
    *c = (Client){.socket = socket};
    set_deadline(c, IDLE_SECONDS);
}

/* Each returns false when the connection is finished. */
static bool client_read(Server *s, Client *c) {
    char chunk[16384];
    long long n = recv(c->socket, chunk, sizeof chunk, 0);
    if (n < 0) return would_block();
    if (n == 0) return false;
    if (c->state != READING) return true; /* discard */
    sb_write(&c->in, chunk, (size_t)n);
    set_deadline(c, IDLE_SECONDS);
    process_input(s, c);
    return true;
}

static bool client_write(Client *c) {
    size_t left = c->out.len - c->sent;
    long long n = send(c->socket, c->out.data + c->sent, left > 1 << 20 ? 1 << 20 : (int)left, 0);
    if (n < 0) return would_block();
    c->sent += (size_t)n;
    set_deadline(c, IDLE_SECONDS);
    if (c->sent == c->out.len) {
        shutdown(c->socket, SHUT_WR);
        c->state = DRAINING;
        set_deadline(c, DRAIN_SECONDS);
    }
    return true;
}

void server_poll(Server *s, int timeout_ms) {
    struct pollfd fds[MAX_CLIENTS + 1];
    int count = s->client_count;
    for (int i = 0; i < count; ++i)
        fds[i] = (struct pollfd){.fd = s->clients[i].socket, .events = s->clients[i].state == WRITING ? POLLOUT : POLLIN};
    bool listening = count < MAX_CLIENTS; /* otherwise new clients wait in the backlog */
    if (listening) fds[count] = (struct pollfd){.fd = s->listener, .events = POLLIN};
    if (poll(fds, (unsigned)(count + listening), timeout_ms) < 0) return;
    double now = now_micros();
    for (int i = count - 1; i >= 0; --i) { /* backwards: closing moves the last client into slot i */
        Client *c = &s->clients[i];
        bool open = true;
        if (fds[i].revents) open = c->state == WRITING ? client_write(c) : client_read(s, c);
        if (!open || c->deadline < now) close_client(s, i);
    }
    if (listening && fds[count].revents) accept_client(s);
}

/* ================================================================ lifecycle */
/* A non-blocking listening socket on the first usable address of the host. */
static Socket open_listener(const char *host, int port) {
    char service[16];
    snprintf(service, sizeof service, "%d", port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE}, *list = NULL;
    if (getaddrinfo(host, service, &hints, &list) != 0) return NO_SOCKET;
    Socket found = NO_SOCKET;
    for (struct addrinfo *a = list; a && found == NO_SOCKET; a = a->ai_next) {
        Socket s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (s == NO_SOCKET) continue;
        int on = 1;
        setsockopt(s, SOL_SOCKET, REUSE_OPTION, (const char *)&on, sizeof on);
        if (bind(s, a->ai_addr, (SockLen)a->ai_addrlen) == 0 && listen(s, 64) == 0 && set_non_blocking(s)) found = s;
        else close_socket(s);
    }
    freeaddrinfo(list);
    return found;
}

static int bound_port(Socket s) {
    struct sockaddr_storage address = {0};
    SockLen size = sizeof address;
    if (getsockname(s, (struct sockaddr *)&address, &size) != 0) return 0;
    return address.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&address)->sin6_port)
                                         : ntohs(((struct sockaddr_in *)&address)->sin_port);
}

Server *server_open(Engine *e, const char *host, int port, const char *web_dir, char *err, size_t err_size) {
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        snprintf(err, err_size, "Windows networking is not available");
        return NULL;
    }
#else
    signal(SIGPIPE, SIG_IGN); /* a client that hangs up must not end the program */
#endif
    Socket listener = open_listener(host, port);
    if (listener == NO_SOCKET) {
        snprintf(err, err_size, "cannot listen on %s:%d. Is another program, or another Sentinel, using that port?", host,
                 port);
#ifdef _WIN32
        WSACleanup();
#endif
        return NULL;
    }
    Server *s = x_calloc(1, sizeof *s);
    s->engine = e;
    s->web_dir = web_dir;
    s->listener = listener;
    s->port = bound_port(listener);
    return s;
}

int server_port(const Server *s) { return s->port; }

void server_close(Server *s) {
    while (s->client_count) close_client(s, s->client_count - 1);
    close_socket(s->listener);
    x_free(s);
#ifdef _WIN32
    WSACleanup();
#endif
}
