// Mongoose 7.24 (cesanta/mongoose), C++17. Cross-file sub-dispatcher.
//
// handle_api_v1() is called from server_main.cpp inside the branch
//   `else if (mg_match(hm->uri, mg_str("/api/v1/#"), NULL)) { handle_api_v1(c, hm); }`.
// Mongoose never strips the matched prefix from hm->uri, so the patterns here are complete paths
// and do NOT need to be joined with "/api/v1". (Contrast: code that slices hm->uri itself, e.g.
// mg_str_n(hm->uri.buf + 7, hm->uri.len - 7), does need prefix composition.)
//
// Expected endpoints:
//   GET     /api/v1/devices        -> handle_devices_list       (user-defined route table row)
//   POST    /api/v1/devices        -> handle_devices_create     (route table row)
//   GET     /api/v1/devices/*      -> handle_device_get         (route table row, * = one segment)
//   DELETE  /api/v1/devices/*      -> handle_device_delete      (route table row)
//   ANY     /api/v1/firmware/#     -> handle_firmware           (route table row, method nullptr => any)
//   GET     /api/v1/stats          -> lambda in kGetRoutes      (std::map<std::string, std::function>, method-first)
//   GET     /api/v1/version        -> lambda in kGetRoutes
//   POST    /api/v1/reboot         -> SystemController::Reboot  (std::map of member-function pointers)
//   POST    /api/v1/factory-reset  -> SystemController::FactoryReset
//   GET     /api/v1/ports/0 .. /api/v1/ports/3 -> handle_port   (path built at runtime: "/api/v1/ports/" + std::to_string(i);
//                                                                 not statically resolvable to literals)

#include <functional>
#include <map>
#include <string>

#include "mongoose.h"

static const char *kJson = "Content-Type: application/json\r\n";
static const int kNumPorts = 4;

static void handle_devices_list(struct mg_connection *c, struct mg_http_message *, struct mg_str *) {
  mg_http_reply(c, 200, kJson, "[]\n");
}

static void handle_devices_create(struct mg_connection *c, struct mg_http_message *hm, struct mg_str *) {
  char *name = mg_json_get_str(hm->body, "$.name");  // heap-allocated, may be NULL
  mg_http_reply(c, 201, kJson, "{%m:%m}\n", MG_ESC("name"), MG_ESC(name ? name : ""));
  mg_free(name);
}

static void handle_device_get(struct mg_connection *c, struct mg_http_message *, struct mg_str *caps) {
  mg_http_reply(c, 200, kJson, "{%m:\"%.*s\"}\n", MG_ESC("id"), (int) caps[0].len, caps[0].buf);
}

static void handle_device_delete(struct mg_connection *c, struct mg_http_message *, struct mg_str *) {
  mg_http_reply(c, 204, "", "");
}

static void handle_firmware(struct mg_connection *c, struct mg_http_message *hm, struct mg_str *caps) {
  mg_http_reply(c, 200, "", "%.*s firmware/%.*s\n", (int) hm->method.len, hm->method.buf,
                (int) caps[0].len, caps[0].buf);
}

static void handle_port(struct mg_connection *c, int port) {
  mg_http_reply(c, 200, kJson, "{%m:%d}\n", MG_ESC("port"), port);
}

struct Route {
  const char *method;   // nullptr = any method
  const char *pattern;  // mg_match() glob
  void (*fn)(struct mg_connection *, struct mg_http_message *, struct mg_str *caps);
};

static const Route kRoutes[] = {
    {"GET", "/api/v1/devices", handle_devices_list},
    {"POST", "/api/v1/devices", handle_devices_create},
    {"GET", "/api/v1/devices/*", handle_device_get},
    {"DELETE", "/api/v1/devices/*", handle_device_delete},
    {nullptr, "/api/v1/firmware/#", handle_firmware},
};

class SystemController {
 public:
  void Reboot(struct mg_connection *c, struct mg_http_message *) {
    mg_http_reply(c, 202, kJson, "true\n");
  }
  void FactoryReset(struct mg_connection *c, struct mg_http_message *) {
    mg_http_reply(c, 202, kJson, "true\n");
  }
};

using HttpFn = std::function<void(struct mg_connection *, struct mg_http_message *)>;
using SystemMethod = void (SystemController::*)(struct mg_connection *, struct mg_http_message *);

bool handle_api_v1(struct mg_connection *c, struct mg_http_message *hm) {
  struct mg_str caps[4];
  for (const Route &r : kRoutes) {
    if ((r.method == nullptr || mg_strcmp(hm->method, mg_str(r.method)) == 0) &&
        mg_match(hm->uri, mg_str(r.pattern), caps)) {
      r.fn(c, hm, caps);
      return true;
    }
  }

  static const std::map<std::string, HttpFn> kGetRoutes = {
      {"/api/v1/stats",
       [](struct mg_connection *conn, struct mg_http_message *) {
         mg_http_reply(conn, 200, kJson, "{%m:%d}\n", MG_ESC("connections"), 1);
       }},
      {"/api/v1/version",
       [](struct mg_connection *conn, struct mg_http_message *) {
         mg_http_reply(conn, 200, kJson, "{%m:%m}\n", MG_ESC("mongoose"), MG_ESC(MG_VERSION));
       }},
  };
  static SystemController controller;
  static const std::map<std::string, SystemMethod> kPostRoutes = {
      {"/api/v1/reboot", &SystemController::Reboot},
      {"/api/v1/factory-reset", &SystemController::FactoryReset},
  };

  std::string uri(hm->uri.buf, hm->uri.len);
  if (mg_strcmp(hm->method, mg_str("GET")) == 0) {
    auto it = kGetRoutes.find(uri);
    if (it != kGetRoutes.end()) {
      it->second(c, hm);
      return true;
    }
    for (int i = 0; i < kNumPorts; ++i) {
      std::string path = "/api/v1/ports/" + std::to_string(i);
      if (mg_match(hm->uri, mg_str(path.c_str()), NULL)) {
        handle_port(c, i);
        return true;
      }
    }
  } else if (mg_strcmp(hm->method, mg_str("POST")) == 0) {
    auto it = kPostRoutes.find(uri);
    if (it != kPostRoutes.end()) {
      (controller.*(it->second))(c, hm);
      return true;
    }
  }
  return false;
}
