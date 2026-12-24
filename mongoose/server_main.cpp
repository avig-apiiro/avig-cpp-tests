// Mongoose 7.24 (cesanta/mongoose, released 2026-11-18), used from C++17.
//
// Mongoose has NO routing table. Every "route" below is an mg_match()/mg_strcmp() comparison on
// hm->uri (and optionally hm->method) inside an event handler that was passed to mg_http_listen().
// hm->uri never contains the query string and is never stripped by Mongoose, so every literal
// pattern is already the full path.
//
// Expected endpoints (port 8000, handler WebServer::EventHandler registered via mg_http_listen):
//   ANY      /api/health          -> WebServer::OnHttpMessage (inline mg_http_reply)  [no method check => any method]
//   GET      /api/time            -> WebServer::HandleTime            (mg_match && mg_strcmp(method,"GET"))
//   POST     /api/login           -> WebServer::HandleLogin           (method checked first, mg_strcasecmp)
//   GET      /api/config          -> WebServer::HandleConfigGet       (nested method if/else under one path)
//   POST     /api/config          -> WebServer::HandleConfigSet
//   GET      /api/users/*         -> WebServer::HandleUserGet         (* = one path segment, captured in caps[0])
//   DELETE   /api/users/*         -> WebServer::HandleUserDelete      (std::string_view method compare)
//   GET      /api/logs/#          -> WebServer::HandleLogs            (# = any suffix incl. '/')
//   PUT      /api/files/*         -> WebServer::UploadChunk           (matched in MG_EV_HTTP_HDRS, mg_http_stream_body)
//   ANY      /api/v1/#            -> handle_api_v1 (api_routes.cpp)   [prefix dispatcher, NOT an endpoint itself]
//   WS       /ws/events           -> mg_ws_upgrade; frames handled in WebServer::OnWsMessage      [WEBSOCKET]
//   GET      /favicon.ico         -> mg_http_serve_file("web_root/favicon.ico")                  [STATIC FILE]
//   STATIC   /#  (fallback else)  -> mg_http_serve_dir root "web_root"                            [STATIC DIR]
//   STATIC   /downloads/#         -> mg_http_serve_dir mount "/downloads=/var/lib/app/downloads"  [STATIC DIR]
//
// Expected endpoints (port 9100, inline captureless lambda passed to mg_http_listen):
//   GET      /metrics             -> lambda in main (mg_strcmp exact compare)
//   ANY      /                    -> lambda in main

#include <cstdio>
#include <string>
#include <string_view>

#include "mongoose.h"

bool handle_api_v1(struct mg_connection *c, struct mg_http_message *hm);  // api_routes.cpp

static const char *kJson = "Content-Type: application/json\r\n";

class WebServer {
 public:
  explicit WebServer(struct mg_mgr *mgr) : mgr_(mgr) {}

  bool Start(const char *listen_url) {
    // Static member function as the C callback; `this` travels in fn_data and is copied onto
    // every accepted connection (c->fn_data).
    return mg_http_listen(mgr_, listen_url, &WebServer::EventHandler, this) != nullptr;
  }

 private:
  static void EventHandler(struct mg_connection *c, int ev, void *ev_data) {
    auto *self = static_cast<WebServer *>(c->fn_data);
    switch (ev) {
      case MG_EV_HTTP_HDRS:
        self->OnHttpHeaders(c, static_cast<struct mg_http_message *>(ev_data));
        break;
      case MG_EV_HTTP_MSG:
        self->OnHttpMessage(c, static_cast<struct mg_http_message *>(ev_data));
        break;
      case MG_EV_WS_MSG:
        self->OnWsMessage(c, static_cast<struct mg_ws_message *>(ev_data));
        break;
      default:
        break;
    }
  }

  // Large uploads are routed when headers arrive, before the body is buffered.
  void OnHttpHeaders(struct mg_connection *c, struct mg_http_message *hm) {
    if (mg_match(hm->uri, mg_str("/api/files/*"), NULL) &&
        mg_strcmp(hm->method, mg_str("PUT")) == 0) {
      mg_http_stream_body(c, hm, &WebServer::UploadChunk, nullptr);
    }
  }

  void OnHttpMessage(struct mg_connection *c, struct mg_http_message *hm) {
    struct mg_str caps[3];
    if (mg_match(hm->uri, mg_str("/api/health"), NULL)) {
      mg_http_reply(c, 200, kJson, "{%m:%m}\n", MG_ESC("status"), MG_ESC("ok"));
    } else if (mg_match(hm->uri, mg_str("/api/time"), NULL) &&
               mg_strcmp(hm->method, mg_str("GET")) == 0) {
      HandleTime(c);
    } else if (mg_strcasecmp(hm->method, mg_str("POST")) == 0 &&
               mg_match(hm->uri, mg_str("/api/login"), NULL)) {
      HandleLogin(c, hm);
    } else if (mg_match(hm->uri, mg_str("/api/config"), NULL)) {
      if (mg_strcmp(hm->method, mg_str("GET")) == 0) {
        HandleConfigGet(c);
      } else if (mg_strcmp(hm->method, mg_str("POST")) == 0) {
        HandleConfigSet(c, hm->body);
      } else {
        mg_http_reply(c, 405, "Allow: GET, POST\r\n", "Method Not Allowed\n");
      }
    } else if (mg_match(hm->uri, mg_str("/api/users/*"), caps)) {
      std::string_view method(hm->method.buf, hm->method.len);
      if (method == "GET") {
        HandleUserGet(c, caps[0]);
      } else if (method == "DELETE") {
        HandleUserDelete(c, caps[0]);
      } else {
        mg_http_reply(c, 405, "", "Method Not Allowed\n");
      }
    } else if (mg_match(hm->uri, mg_str("/api/logs/#"), caps) &&
               mg_strcmp(hm->method, mg_str("GET")) == 0) {
      HandleLogs(c, hm, caps[0]);
    } else if (mg_match(hm->uri, mg_str("/api/v1/#"), NULL)) {
      if (!handle_api_v1(c, hm)) {
        mg_http_reply(c, 404, kJson, "{%m:%m}\n", MG_ESC("error"), MG_ESC("not found"));
      }
    } else if (mg_match(hm->uri, mg_str("/ws/events"), NULL)) {
      mg_ws_upgrade(c, hm, NULL);  // WEBSOCKET: later frames arrive as MG_EV_WS_MSG
    } else if (mg_match(hm->uri, mg_str("/favicon.ico"), NULL)) {
      struct mg_http_serve_opts opts = {};
      mg_http_serve_file(c, hm, "web_root/favicon.ico", &opts);  // STATIC FILE
    } else {
      struct mg_http_serve_opts opts = {};
      // STATIC DIR: "PATH,/PREFIX=PATH" mount syntax is parsed by mg_http_serve_dir itself.
      opts.root_dir = "web_root,/downloads=/var/lib/app/downloads";
      opts.enable_dir_listing = false;
      mg_http_serve_dir(c, hm, &opts);
    }
  }

  void OnWsMessage(struct mg_connection *c, struct mg_ws_message *wm) {
    mg_ws_send(c, wm->data.buf, wm->data.len, WEBSOCKET_OP_TEXT);
  }

  static bool UploadChunk(struct mg_http_message *hm, struct mg_str *data, void **user_data) {
    if (hm != nullptr) {
      *user_data = std::fopen("/tmp/upload.bin", "wb");
      return *user_data != nullptr;
    }
    if (data != nullptr) {
      return std::fwrite(data->buf, 1, data->len, static_cast<FILE *>(*user_data)) == data->len;
    }
    if (*user_data != nullptr) {
      std::fclose(static_cast<FILE *>(*user_data));
    }
    return true;
  }

  void HandleTime(struct mg_connection *c) {
    mg_http_reply(c, 200, kJson, "{%m:%lu}\n", MG_ESC("uptime_ms"), (unsigned long) mg_millis());
  }

  void HandleLogin(struct mg_connection *c, struct mg_http_message *hm) {
    char user[64], pass[64];
    mg_http_creds(hm, user, sizeof(user), pass, sizeof(pass));
    mg_http_reply(c, user[0] ? 200 : 401, kJson, "{%m:%m}\n", MG_ESC("user"), MG_ESC(user));
  }

  void HandleConfigGet(struct mg_connection *c) {
    mg_http_reply(c, 200, kJson, "{%m:%d}\n", MG_ESC("log_level"), log_level_);
  }

  void HandleConfigSet(struct mg_connection *c, struct mg_str body) {
    log_level_ = (int) mg_json_get_long(body, "$.log_level", log_level_);
    mg_http_reply(c, 200, kJson, "true\n");
  }

  void HandleUserGet(struct mg_connection *c, struct mg_str id) {
    mg_http_reply(c, 200, kJson, "{%m:\"%.*s\"}\n", MG_ESC("id"), (int) id.len, id.buf);
  }

  void HandleUserDelete(struct mg_connection *c, struct mg_str id) {
    (void) id;
    mg_http_reply(c, 204, "", "");
  }

  void HandleLogs(struct mg_connection *c, struct mg_http_message *hm, struct mg_str rest) {
    char limit[16] = "100";
    mg_http_get_var(&hm->query, "limit", limit, sizeof(limit));
    mg_http_reply(c, 200, "", "log %.*s limit=%s\n", (int) rest.len, rest.buf, limit);
  }

  struct mg_mgr *mgr_;
  int log_level_ = 2;
};

int main() {
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  WebServer server(&mgr);
  server.Start("http://0.0.0.0:8000");

  // A captureless lambda converts to mg_event_handler_t.
  mg_http_listen(
      &mgr, "http://127.0.0.1:9100",
      [](struct mg_connection *c, int ev, void *ev_data) {
        if (ev != MG_EV_HTTP_MSG) {
          return;
        }
        auto *hm = static_cast<struct mg_http_message *>(ev_data);
        if (mg_strcmp(hm->uri, mg_str("/metrics")) == 0 &&
            mg_strcmp(hm->method, mg_str("GET")) == 0) {
          mg_http_reply(c, 200, "Content-Type: text/plain\r\n", "up 1\n");
        } else if (mg_strcmp(hm->uri, mg_str("/")) == 0) {
          mg_http_reply(c, 200, "", "metrics endpoint: /metrics\n");
        } else {
          mg_http_reply(c, 404, "", "Not found\n");
        }
      },
      nullptr);

  for (;;) {
    mg_mgr_poll(&mgr, 1000);
  }
  mg_mgr_free(&mgr);
  return 0;
}
