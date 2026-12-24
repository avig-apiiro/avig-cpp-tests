// libevent evhttp server (libevent 2.2.2-alpha / 2.1.13-stable API; ws.h needs 2.2.x).
// Built as C++17, so it shows the C++ handler shapes: free functions, captureless lambdas, static member trampolines.
//
// evhttp_set_cb() is an EXACT match on the URI-decoded path (query string stripped). It takes no HTTP method.
// A route accepts every method the server allows: GET|POST|HEAD|PUT|DELETE by default, or what evhttp_set_allowed_methods sets.
// A callback narrows the method itself with evhttp_request_get_command().
//
// Expected endpoints (ANY = every allowed method; here GET|POST|PUT|DELETE|PATCH|OPTIONS after evhttp_set_allowed_methods):
//   GET     /health                 -> health_cb                      (free function; rejects non-GET in body)
//   ANY     /dump                   -> dump_request_cb                (free function; switch over all methods in body)
//   POST    /api/v1/login           -> lambda in main()               (captureless lambda; == EVHTTP_REQ_POST check)
//   GET     /api/v1/items           -> ItemsController::on_request -> ItemsController::list    (static trampoline + this)
//   POST    /api/v1/items           -> ItemsController::on_request -> ItemsController::create
//   ANY     /metrics                -> metrics_cb                     (path from #define METRICS_PATH)
//   GET     /ws                     -> chat_ws_cb                     [WEBSOCKET: calls evws_new_session]
//   ANY     /legacy                 -> (removed again by evhttp_del_cb; not live)
//   GET     /users/{id}             -> fallback_cb -> users_show      (hand-written strncmp in the generic callback)
//   GET     /static/*               -> fallback_cb -> serve_static    [STATIC FILES under ./public, hand-written]
//   ANY     *                       -> fallback_cb                    (evhttp_set_gencb catch-all, 404 otherwise)
//   vhost "admin.example.com" (+ alias "admin.internal"):
//   GET     /                       -> admin_index_cb                 (evhttp_set_cb on the vhost evhttp object)
//   ANY     /stats                  -> admin_stats_cb
// The API routes in api_routes.cpp (register_api_routes) are also mounted on `http`.

#include <event2/event.h>
#include <event2/http.h>
#include <event2/buffer.h>
#include <event2/keyvalq_struct.h>
#include <event2/ws.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "api_routes.hpp"

#define METRICS_PATH "/metrics"

static const char *const kLegacyPath = "/legacy";

static void health_cb(struct evhttp_request *req, void *arg)
{
    (void)arg;
    if (evhttp_request_get_command(req) != EVHTTP_REQ_GET) {
        evhttp_send_error(req, 405, "Method Not Allowed");
        return;
    }
    struct evbuffer *out = evhttp_request_get_output_buffer(req);
    evbuffer_add_printf(out, "ok\n");
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

static void dump_request_cb(struct evhttp_request *req, void *arg)
{
    (void)arg;
    const char *cmdtype = "unknown";
    switch (evhttp_request_get_command(req)) {
    case EVHTTP_REQ_GET: cmdtype = "GET"; break;
    case EVHTTP_REQ_POST: cmdtype = "POST"; break;
    case EVHTTP_REQ_HEAD: cmdtype = "HEAD"; break;
    case EVHTTP_REQ_PUT: cmdtype = "PUT"; break;
    case EVHTTP_REQ_DELETE: cmdtype = "DELETE"; break;
    case EVHTTP_REQ_OPTIONS: cmdtype = "OPTIONS"; break;
    case EVHTTP_REQ_PATCH: cmdtype = "PATCH"; break;
    default: break;
    }
    std::printf("%s %s\n", cmdtype, evhttp_request_get_uri(req));
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

static void metrics_cb(struct evhttp_request *req, void *)
{
    evbuffer_add_printf(evhttp_request_get_output_buffer(req), "requests_total 1\n");
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

// Class-based handler. evhttp only takes a C function pointer, so a static member function is registered
// and `this` travels in cb_arg.
class ItemsController {
public:
    void attach(struct evhttp *http, const std::string &base)
    {
        std::string path = base + "/items";
        evhttp_set_cb(http, path.c_str(), &ItemsController::on_request, this);
    }

private:
    static void on_request(struct evhttp_request *req, void *self)
    {
        auto *controller = static_cast<ItemsController *>(self);
        enum evhttp_cmd_type method = evhttp_request_get_command(req);
        if (method == EVHTTP_REQ_GET) {
            controller->list(req);
        } else if (method == EVHTTP_REQ_POST) {
            controller->create(req);
        } else {
            evhttp_send_error(req, 405, nullptr);
        }
    }

    void list(struct evhttp_request *req)
    {
        evbuffer_add_printf(evhttp_request_get_output_buffer(req), "[]");
        evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
    }

    void create(struct evhttp_request *req)
    {
        evhttp_send_reply(req, 201, "Created", nullptr);
    }
};

// ---- WebSocket (libevent >= 2.2): an ordinary evhttp_set_cb route whose callback upgrades the request. ----
static void on_ws_message(struct evws_connection *conn, int type, const unsigned char *data, size_t len, void *arg)
{
    (void)type;
    (void)arg;
    std::string text(reinterpret_cast<const char *>(data), len);
    evws_send_text(conn, text.c_str());
}

static void chat_ws_cb(struct evhttp_request *req, void *arg)
{
    struct evws_connection *conn = evws_new_session(req, on_ws_message, arg, 0);
    if (conn == nullptr) {
        return;
    }
}

// ---- Hand-written routing inside the generic callback: no routing table, plain string comparisons. ----
static void users_show(struct evhttp_request *req, const char *id)
{
    evbuffer_add_printf(evhttp_request_get_output_buffer(req), "{\"id\":\"%s\"}", id);
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

static void serve_static(struct evhttp_request *req, const char *doc_root, const char *rel_path)
{
    std::string full = std::string(doc_root) + "/" + rel_path;
    (void)full;
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

static void fallback_cb(struct evhttp_request *req, void *arg)
{
    const char *doc_root = static_cast<const char *>(arg);
    const struct evhttp_uri *uri = evhttp_request_get_evhttp_uri(req);
    const char *path = evhttp_uri_get_path(uri);
    if (path == nullptr) {
        path = "/";
    }

    if (evhttp_request_get_command(req) == EVHTTP_REQ_GET && std::strncmp(path, "/users/", 7) == 0) {
        users_show(req, path + 7);
        return;
    }
    if (evhttp_request_get_command(req) == EVHTTP_REQ_GET && std::strncmp(path, "/static/", 8) == 0) {
        serve_static(req, doc_root, path + 8);
        return;
    }
    evhttp_send_error(req, HTTP_NOTFOUND, "Not Found");
}

static void admin_index_cb(struct evhttp_request *req, void *)
{
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

static void admin_stats_cb(struct evhttp_request *req, void *)
{
    evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
}

int main()
{
    struct event_base *base = event_base_new();
    struct evhttp *http = evhttp_new(base);

    evhttp_set_allowed_methods(http,
        EVHTTP_REQ_GET | EVHTTP_REQ_POST | EVHTTP_REQ_PUT | EVHTTP_REQ_DELETE | EVHTTP_REQ_PATCH | EVHTTP_REQ_OPTIONS);

    evhttp_set_cb(http, "/health", health_cb, nullptr);
    evhttp_set_cb(http, "/dump", dump_request_cb, nullptr);
    evhttp_set_cb(http, METRICS_PATH, metrics_cb, nullptr);

    evhttp_set_cb(http, "/api/v1/login", [](struct evhttp_request *req, void *) {
        if (evhttp_request_get_command(req) == EVHTTP_REQ_POST) {
            evhttp_send_reply(req, HTTP_OK, "OK", nullptr);
        } else {
            evhttp_send_error(req, 405, nullptr);
        }
    }, nullptr);

    static ItemsController items;
    items.attach(http, "/api/v1");

    evhttp_set_cb(http, "/ws", chat_ws_cb, nullptr);

    evhttp_set_cb(http, kLegacyPath, dump_request_cb, nullptr);
    evhttp_del_cb(http, kLegacyPath);

    register_api_routes(http, "/api/v2");

    static char doc_root[] = "./public";
    evhttp_set_gencb(http, fallback_cb, doc_root);

    struct evhttp *admin = evhttp_new(base);
    evhttp_set_cb(admin, "/", admin_index_cb, nullptr);
    evhttp_set_cb(admin, "/stats", admin_stats_cb, nullptr);
    evhttp_add_virtual_host(http, "admin.example.com", admin);
    evhttp_add_server_alias(admin, "admin.internal");

    if (evhttp_bind_socket(http, "0.0.0.0", 8080) != 0) {
        return 1;
    }
    event_base_dispatch(base);
    evhttp_free(http);
    event_base_free(base);
    return 0;
}
