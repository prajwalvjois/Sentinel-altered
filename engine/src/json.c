// ============================================================
// DSA IN THIS FILE (search for the names in capitals)
//   DATA STRUCTURE: JSON VALUE TREE (N-ARY TREE)
//   ALGORITHM: BINARY SEARCH (SORTED KEYS)
//   ALGORITHM: RECURSIVE-DESCENT PARSING
// Struct definition: engine/include/sentinel/json.h
// This is supporting code: it carries the engine's results to the web UI.
// ============================================================

#include "sentinel/json.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 200 /* nesting limit, so hostile input cannot exhaust the stack */

static const Json k_null = {.type = JSON_NULL};

// ============================================================
// DATA STRUCTURE: JSON VALUE TREE (N-ARY TREE)
// ============================================================
// Every value is a node. Arrays and objects own a dynamic array items[] of
// child nodes; an object also has keys[], sorted and parallel to items[].

/* ------------------------------------------------------------ construction */
static Json *make(JsonType type) {
    Json *j = x_calloc(1, sizeof *j);
    j->type = type;
    return j;
}

Json *json_null(void) { return make(JSON_NULL); }
Json *json_array(void) { return make(JSON_ARRAY); }
Json *json_object(void) { return make(JSON_OBJECT); }

Json *json_bool(bool b) {
    Json *j = make(JSON_BOOL);
    j->boolean = b;
    return j;
}

Json *json_num(double n) {
    Json *j = make(JSON_NUMBER);
    j->number = n;
    return j;
}

Json *json_str(const char *s) {
    Json *j = make(JSON_STRING);
    j->string = x_strdup(s);
    return j;
}

Json *json_strf(const char *fmt, ...) {
    StrBuf b = {0};
    va_list ap;
    va_start(ap, fmt);
    sb_vprintf(&b, fmt, ap);
    va_end(ap);
    Json *j = make(JSON_STRING);
    j->string = b.data; /* the buffer becomes the value */
    return j;
}

// Function: json_clone (Copy a Tree)
// Purpose: Deep copy: the node first, then each child recursively.
// Complexity: O(size of the tree).
Json *json_clone(const Json *j) {
    Json *c = make(j->type);
    c->boolean = j->boolean;
    c->number = j->number;
    if (j->string) c->string = x_strdup(j->string);
    if (j->len) {
        c->len = c->cap = j->len;
        c->items = x_malloc((size_t)j->len * sizeof *c->items);
        for (int i = 0; i < j->len; ++i) c->items[i] = json_clone(j->items[i]);
        if (j->keys) {
            c->keys = x_malloc((size_t)j->len * sizeof *c->keys);
            for (int i = 0; i < j->len; ++i) c->keys[i] = x_strdup(j->keys[i]);
        }
    }
    return c;
}

// Function: json_free (Delete a Tree)
// Purpose: Frees all children before the node (post-order).
// Complexity: O(size of the tree).
void json_free(Json *j) {
    if (!j) return;
    for (int i = 0; i < j->len; ++i) {
        json_free(j->items[i]);
        if (j->keys) x_free(j->keys[i]);
    }
    x_free(j->items);
    x_free(j->keys);
    x_free(j->string);
    x_free(j);
}

// Function: reserve_one (Grow the Child Array)
// Purpose: Room for one more child, by doubling the capacity.
// Complexity: O(1) amortised.
static void reserve_one(Json *j) {
    if (j->len < j->cap) return;
    j->cap = j->cap ? j->cap * 2 : 4;
    j->items = x_realloc(j->items, (size_t)j->cap * sizeof *j->items);
    if (j->type == JSON_OBJECT) j->keys = x_realloc(j->keys, (size_t)j->cap * sizeof *j->keys);
}

// Function: json_push (Append a Child)
// Purpose: Adds a value at the end of an array node.
// Complexity: O(1) amortised.
void json_push(Json *array, Json *value) {
    reserve_one(array);
    array->items[array->len++] = value;
}

// ============================================================
// ALGORITHM: BINARY SEARCH (SORTED KEYS)
// ============================================================
// Function: find_key (Binary Search)
// Purpose: Position of key in an object, or where it should be inserted.
// Logic: The answer is always in [lo, hi). Each comparison with the middle
// key discards half of the range.
// Complexity: O(log n) key comparisons for n keys.
/* Binary search over the sorted keys. Returns the index, or where to insert. */
static int find_key(const Json *object, const char *key, bool *found) {
    int lo = 0, hi = object->len;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(object->keys[mid], key);
        if (c == 0) {
            *found = true;
            return mid;
        }
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    *found = false;
    return lo;
}

// Function: json_set (Insert into a Sorted Array)
// Purpose: Sets key = value in an object, replacing an old value.
// Logic: Binary search finds the position; memmove shifts the later keys one
// place to the right, so keys[] stays sorted.
// Complexity: O(log n) to search + O(n) to shift.
void json_set(Json *object, const char *key, Json *value) {
    bool found;
    int i = find_key(object, key, &found);
    if (found) {
        json_free(object->items[i]);
        object->items[i] = value;
        return;
    }
    reserve_one(object);
    size_t tail = (size_t)(object->len - i);
    memmove(object->items + i + 1, object->items + i, tail * sizeof *object->items);
    memmove(object->keys + i + 1, object->keys + i, tail * sizeof *object->keys);
    object->items[i] = value;
    object->keys[i] = x_strdup(key);
    ++object->len;
}

void json_set_num(Json *o, const char *key, double n) { json_set(o, key, json_num(n)); }
void json_set_str(Json *o, const char *key, const char *s) { json_set(o, key, json_str(s)); }
void json_set_bool(Json *o, const char *key, bool b) { json_set(o, key, json_bool(b)); }

/* ------------------------------------------------------------------- reads */
// Function: json_get (Search)
// Purpose: Value stored under key, or a JSON null. Uses find_key.
// Complexity: O(log n) key comparisons.
const Json *json_get(const Json *object, const char *key) {
    if (!object || object->type != JSON_OBJECT) return &k_null;
    bool found;
    int i = find_key(object, key, &found);
    return found ? object->items[i] : &k_null;
}

const Json *json_at(const Json *array, int index) {
    if (!array || array->type != JSON_ARRAY || index < 0 || index >= array->len) return &k_null;
    return array->items[index];
}

bool json_has(const Json *object, const char *key) {
    bool found = false;
    if (object && object->type == JSON_OBJECT) find_key(object, key, &found);
    return found;
}

const char *json_get_str(const Json *object, const char *key, const char *def) {
    const Json *v = json_get(object, key);
    return v->string ? v->string : def;
}

double json_get_num(const Json *object, const char *key, double def) {
    const Json *v = json_get(object, key);
    if (v->type == JSON_NUMBER) return v->number;
    if (v->type == JSON_STRING && v->string[0]) {
        char *end = NULL;
        double d = strtod(v->string, &end);
        if (*end == '\0') return d;
    }
    return def;
}

int json_get_int(const Json *object, const char *key, int def) {
    double d = json_get_num(object, key, def);
    if (!(d > INT_MIN)) return INT_MIN; /* also catches NaN */
    return d >= INT_MAX ? INT_MAX : (int)d;
}

bool json_get_bool(const Json *object, const char *key, bool def) {
    const Json *v = json_get(object, key);
    return v->type == JSON_BOOL ? v->boolean : def;
}

/* -------------------------------------------------------------- serializer */
static void write_string(const char *s, StrBuf *out) {
    sb_putc(out, '"');
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
            case '"': sb_puts(out, "\\\""); break;
            case '\\': sb_puts(out, "\\\\"); break;
            case '\n': sb_puts(out, "\\n"); break;
            case '\r': sb_puts(out, "\\r"); break;
            case '\t': sb_puts(out, "\\t"); break;
            default:
                if (c < 0x20) sb_printf(out, "\\u%04x", c);
                else sb_putc(out, (char)c);
        }
    }
    sb_putc(out, '"');
}

static void write_number(double n, StrBuf *out) {
    if (!isfinite(n)) {
        sb_puts(out, "null");
        return;
    }
    double r = round(n);
    if (fabs(n - r) < 1e-9 && fabs(n) < 9e15) sb_printf(out, "%lld", (long long)r);
    else sb_printf(out, "%.6g", n);
}

// Function: json_write (Pre-Order Traversal)
// Purpose: Writes the tree as JSON text, recursing into every child.
// Complexity: O(size of the output).
void json_write(const Json *j, StrBuf *out) {
    switch (j->type) {
        case JSON_NULL: sb_puts(out, "null"); break;
        case JSON_BOOL: sb_puts(out, j->boolean ? "true" : "false"); break;
        case JSON_NUMBER: write_number(j->number, out); break;
        case JSON_STRING: write_string(j->string, out); break;
        case JSON_ARRAY:
        case JSON_OBJECT: {
            bool object = j->type == JSON_OBJECT;
            sb_putc(out, object ? '{' : '[');
            for (int i = 0; i < j->len; ++i) {
                if (i) sb_putc(out, ',');
                if (object) {
                    write_string(j->keys[i], out);
                    sb_putc(out, ':');
                }
                json_write(j->items[i], out);
            }
            sb_putc(out, object ? '}' : ']');
            break;
        }
    }
}

char *json_dump(const Json *j) {
    StrBuf b = {0};
    json_write(j, &b);
    return b.data;
}

// ============================================================
// ALGORITHM: RECURSIVE-DESCENT PARSING
// ============================================================
// One function per grammar rule. parse_value looks at the next character and
// calls parse_object, parse_array, parse_string or parse_number; the first
// two call parse_value again for their children.
// Complexity: about O(length of the text); each object key also costs one
// sorted insertion (json_set).

/* ------------------------------------------------------------------ parser
 * Recursive descent. Each function returns NULL on error, after recording the
 * first message in the parser. */
typedef struct {
    const char *text;
    size_t pos;
    int depth;
    const char *error;
    size_t error_pos;
} Parser;

static Json *parse_value(Parser *p);

static void *fail(Parser *p, const char *message) {
    if (!p->error) {
        p->error = message;
        p->error_pos = p->pos;
    }
    return NULL;
}

static char peek(const Parser *p) { return p->text[p->pos]; } /* '\0' at the end */

static void skip_space(Parser *p) {
    while (peek(p) == ' ' || peek(p) == '\t' || peek(p) == '\n' || peek(p) == '\r') ++p->pos;
}

static bool match(Parser *p, const char *literal) {
    size_t n = strlen(literal);
    if (strncmp(p->text + p->pos, literal, n) != 0) return false;
    p->pos += n;
    return true;
}

static void put_utf8(StrBuf *b, unsigned cp) {
    if (cp < 0x80) {
        sb_putc(b, (char)cp);
    } else if (cp < 0x800) {
        sb_putc(b, (char)(0xC0 | (cp >> 6)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        sb_putc(b, (char)(0xE0 | (cp >> 12)));
        sb_putc(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    } else {
        sb_putc(b, (char)(0xF0 | (cp >> 18)));
        sb_putc(b, (char)(0x80 | ((cp >> 12) & 0x3F)));
        sb_putc(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    }
}

/* Four hex digits, or -1. */
static int parse_hex4(Parser *p) {
    int v = 0;
    for (int i = 0; i < 4; ++i) {
        char c = peek(p);
        int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return -1;
        v = v * 16 + d;
        ++p->pos;
    }
    return v;
}

static bool parse_unicode(Parser *p, StrBuf *b) {
    int cp = parse_hex4(p);
    if (cp >= 0xD800 && cp < 0xDC00 && match(p, "\\u")) { /* surrogate pair */
        int low = parse_hex4(p);
        if (low < 0xDC00 || low > 0xDFFF) return false;
        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
    }
    if (cp <= 0) return false; /* \u0000 would cut a C string short */
    put_utf8(b, (unsigned)cp);
    return true;
}

static char *parse_string(Parser *p) {
    StrBuf b = {0};
    sb_puts(&b, "");
    ++p->pos; /* opening quote */
    while (peek(p) != '"') {
        char c = peek(p);
        if (!c) goto unterminated;
        ++p->pos;
        if (c != '\\') {
            sb_putc(&b, c);
            continue;
        }
        char e = peek(p);
        if (!e) goto unterminated;
        ++p->pos;
        switch (e) {
            case '"': case '\\': case '/': sb_putc(&b, e); break;
            case 'b': sb_putc(&b, '\b'); break;
            case 'f': sb_putc(&b, '\f'); break;
            case 'n': sb_putc(&b, '\n'); break;
            case 'r': sb_putc(&b, '\r'); break;
            case 't': sb_putc(&b, '\t'); break;
            case 'u':
                if (parse_unicode(p, &b)) break;
                sb_free(&b);
                return fail(p, "bad unicode escape");
            default: sb_free(&b); return fail(p, "bad escape");
        }
    }
    ++p->pos;
    return b.data;
unterminated:
    sb_free(&b);
    return fail(p, "unterminated string");
}

static Json *parse_number(Parser *p) {
    size_t start = p->pos;
    p->pos += strspn(p->text + start, "+-.0123456789eE");
    char *digits = x_strdup(p->text + start);
    digits[p->pos - start] = '\0';
    Json *j = json_num(strtod(digits, NULL));
    x_free(digits);
    StrBuf b = {0};
    sb_printf(&b, "%g", j->number);
    j->string = b.data;
    return j;
}

static Json *parse_array(Parser *p) {
    Json *a = json_array();
    ++p->pos;
    skip_space(p);
    if (match(p, "]")) return a;
    while (true) {
        Json *v = parse_value(p);
        if (!v) break;
        json_push(a, v);
        skip_space(p);
        if (match(p, "]")) return a;
        if (match(p, ",")) continue;
        fail(p, peek(p) ? "expected , or ]" : "unterminated array");
        break;
    }
    json_free(a);
    return NULL;
}

static Json *parse_object(Parser *p) {
    Json *o = json_object();
    ++p->pos;
    skip_space(p);
    if (match(p, "}")) return o;
    while (true) {
        skip_space(p);
        if (peek(p) != '"') {
            fail(p, "expected key");
            break;
        }
        char *key = parse_string(p);
        if (!key) break;
        skip_space(p);
        Json *v = match(p, ":") ? parse_value(p) : fail(p, "expected :");
        if (v) json_set(o, key, v);
        x_free(key);
        if (!v) break;
        skip_space(p);
        if (match(p, "}")) return o;
        if (match(p, ",")) continue;
        fail(p, peek(p) ? "expected , or }" : "unterminated object");
        break;
    }
    json_free(o);
    return NULL;
}

static Json *parse_value(Parser *p) {
    skip_space(p);
    char c = peek(p);
    if (!c) return fail(p, "unexpected end");
    if (c == '{' || c == '[') {
        if (p->depth >= MAX_DEPTH) return fail(p, "nested too deeply");
        ++p->depth;
        Json *j = c == '{' ? parse_object(p) : parse_array(p);
        --p->depth;
        return j;
    }
    if (c == '"') {
        char *s = parse_string(p);
        if (!s) return NULL;
        Json *j = make(JSON_STRING);
        j->string = s;
        return j;
    }
    if (match(p, "true")) return json_bool(true);
    if (match(p, "false")) return json_bool(false);
    if (match(p, "null")) return json_null();
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p);
    return fail(p, "unexpected character");
}

Json *json_parse(const char *text, char *err, size_t err_size) {
    Parser p = {.text = text};
    Json *j = parse_value(&p);
    skip_space(&p);
    if (j && peek(&p)) {
        json_free(j);
        j = fail(&p, "trailing characters");
    }
    if (!j && err_size) snprintf(err, err_size, "JSON parse error at %zu: %s", p.error_pos, p.error);
    return j;
}
