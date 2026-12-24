// Legacy Mongoose API shapes that are still common in vendored copies (mongoose.h/.c dropped into a repo).
// The two branches need different mongoose.h versions; projects that support both select one with a
// project macro, and a tree-sitter parse sees both.
//
// Branch A: Mongoose 6.18 (#if USE_MONGOOSE_6). The only Mongoose generation with a real
// route-registration call (mg_register_http_endpoint). Its pattern is a glob PREFIX match and the
// longest match wins, so "/api/v0/status" also serves "/api/v0/status/x" and "/api/v0/statusX".
//   ANY     /api/v0/status         -> handle_status_v6      (mg_register_http_endpoint)
//   ANY     /api/v0/admin          -> handle_admin_v6       (mg_register_http_endpoint_opt, digest auth)
//   GET     /api/v0/info           -> ev_handler_v6         (mg_vcmp on hm->uri and hm->method)
//   WS      /ws (handshake)        -> ev_handler_v6         (MG_EV_WEBSOCKET_HANDSHAKE_REQUEST; upgrade is automatic) [WEBSOCKET]
//   STATIC  /#                     -> mg_serve_http, document_root "web_root"                                       [STATIC DIR]
//
// Branch B: Mongoose 7.0 - 7.13 (default). 4-argument handler, mg_http_match_uri(), mg_vcmp(), mg_str.ptr.
// mg_http_match_uri, mg_vcmp, mg_vcasecmp and mg_globmatch were removed in 7.14.
//   GET     /api/v0/info           -> fn_v7                 (mg_http_match_uri && mg_vcmp(&hm->method, "GET"))
//   POST    /api/v0/echo           -> handle_echo_v7        (mg_vcasecmp method, then mg_http_match_uri)
//   ANY     /api/v0/items/*        -> fn_v7                 (mg_globmatch with explicit pattern length)
//   ANY     /api/v0/legacy         -> fn_v7                 (mg_vcmp exact compare on hm->uri)
//   WS      /ws                    -> mg_ws_upgrade                                       [WEBSOCKET]
//   STATIC  /#                     -> mg_http_serve_dir root "web_root"                   [STATIC DIR]

#include <cstring>

#include "mongoose.h"

#if defined(USE_MONGOOSE_6)

static struct mg_serve_http_opts s_http_server_opts;

static void handle_status_v6(struct mg_connection *nc, int ev, void *ev_data) {
  (void) ev;
  (void) ev_data;
  mg_send_head(nc, 200, 2, "Content-Type: text/plain");
  mg_printf(nc, "%s", "ok");
}

static void handle_admin_v6(struct mg_connection *nc, int ev, void *ev_data) {
  (void) ev;
  (void) ev_data;
  mg_printf(nc, "HTTP/1.0 200 OK\r\n\r\n[admin]");
  nc->flags |= MG_F_SEND_AND_CLOSE;
}

static void ev_handler_v6(struct mg_connection *nc, int ev, void *ev_data) {
  struct http_message *hm = (struct http_message *) ev_data;
  switch (ev) {
    case MG_EV_HTTP_REQUEST:
      if (mg_vcmp(&hm->uri, "/api/v0/info") == 0 && mg_vcmp(&hm->method, "GET") == 0) {
        mg_send_head(nc, 200, -1, "Content-Type: application/json");
        mg_printf_http_chunk(nc, "{\"version\":\"%s\"}", MG_VERSION);
        mg_send_http_chunk(nc, "", 0);
      } else {
        mg_serve_http(nc, hm, s_http_server_opts);  // STATIC DIR
      }
      break;
    case MG_EV_WEBSOCKET_HANDSHAKE_REQUEST:
      if (mg_vcmp(&hm->uri, "/ws") != 0) {
        mg_http_send_error(nc, 404, "Not Found");
      }
      break;
    case MG_EV_WEBSOCKET_FRAME: {
      struct websocket_message *wm = (struct websocket_message *) ev_data;
      mg_send_websocket_frame(nc, WEBSOCKET_OP_TEXT, wm->data, wm->size);
      break;
    }
    default:
      break;
  }
}

int main() {
  struct mg_mgr mgr;
  mg_mgr_init(&mgr, NULL);
  struct mg_connection *nc = mg_bind(&mgr, "8000", ev_handler_v6);
  mg_set_protocol_http_websocket(nc);
  s_http_server_opts.document_root = "web_root";

  mg_register_http_endpoint(nc, "/api/v0/status", handle_status_v6);

  struct mg_http_endpoint_opts admin_opts;
  std::memset(&admin_opts, 0, sizeof(admin_opts));
  admin_opts.auth_domain = "example.com";
  admin_opts.auth_file = "htdigest.txt";
  mg_register_http_endpoint_opt(nc, "/api/v0/admin", handle_admin_v6, admin_opts);

  for (;;) {
    mg_mgr_poll(&mgr, 1000);
  }
  mg_mgr_free(&mgr);
  return 0;
}

#else  // Mongoose 7.0 - 7.13

static void handle_echo_v7(struct mg_connection *c, struct mg_http_message *hm) {
  mg_http_reply(c, 200, "", "%.*s", (int) hm->body.len, hm->body.ptr);
}

static void fn_v7(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  (void) fn_data;
  if (ev != MG_EV_HTTP_MSG) {
    return;
  }
  struct mg_http_message *hm = (struct mg_http_message *) ev_data;
  if (mg_http_match_uri(hm, "/api/v0/info") && mg_vcmp(&hm->method, "GET") == 0) {
    mg_http_reply(c, 200, "Content-Type: application/json\r\n", "{\"version\":\"%s\"}\n", MG_VERSION);
  } else if (mg_vcasecmp(&hm->method, "POST") == 0 && mg_http_match_uri(hm, "/api/v0/echo")) {
    handle_echo_v7(c, hm);
  } else if (mg_globmatch("/api/v0/items/*", 15, hm->uri.ptr, hm->uri.len)) {
    mg_http_reply(c, 200, "", "item %.*s\n", (int) hm->uri.len, hm->uri.ptr);
  } else if (mg_vcmp(&hm->uri, "/api/v0/legacy") == 0) {
    mg_http_reply(c, 410, "", "Gone\n");
  } else if (mg_http_match_uri(hm, "/ws")) {
    mg_ws_upgrade(c, hm, NULL);  // WEBSOCKET
  } else {
    struct mg_http_serve_opts opts;
    std::memset(&opts, 0, sizeof(opts));
    opts.root_dir = "web_root";
    mg_http_serve_dir(c, hm, &opts);  // STATIC DIR
  }
}

int main() {
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_http_listen(&mgr, "http://0.0.0.0:8000", fn_v7, NULL);
  for (;;) {
    mg_mgr_poll(&mgr, 1000);
  }
  mg_mgr_free(&mgr);
  return 0;
}

#endif
