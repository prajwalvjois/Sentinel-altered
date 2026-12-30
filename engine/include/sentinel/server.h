/* server.h - a small HTTP/1.1 server for the web UI and the JSON API.
 *
 *   POST /api/<command>      body = JSON arguments -> {ok, result|error, micros}
 *   GET  /api/<command>?a=b  same, arguments from the query string
 *   GET  /api/health
 *   GET  /anything-else      a file from web_dir, or its index.html
 *
 * One thread serves every connection with poll(), so the engine never has to
 * cope with two commands at once. */
#ifndef SENTINEL_SERVER_H
#define SENTINEL_SERVER_H

#include "sentinel/engine.h"

typedef struct Server Server;

/* Starts listening; port 0 picks a free port. The engine and web_dir (NULL if
 * there is no built UI) must outlive the server. NULL, with err filled, on
 * failure. */
Server *server_open(Engine *e, const char *host, int port, const char *web_dir, char *err, size_t err_size);
int server_port(const Server *s);
/* Waits up to timeout_ms for network activity and handles it. */
void server_poll(Server *s, int timeout_ms);
void server_close(Server *s);

#endif
