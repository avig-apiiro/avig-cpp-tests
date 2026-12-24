// libhttpserver 0.19.0 (released 2023-06-15) - the last v1-line release; v1 API REMOVED in 2.0.0 but still the
// version shipped by most distro packages and found in most existing code.
// Only one registration API: webserver::register_resource(path, http_resource*, bool family = false).
//
// Expected endpoints:
//   ANY     /hello                                     -> hello_world_resource::render  (render() handles every verb)
//   GET     /users/{id}                                -> user_resource::render_GET
//   POST    /users/{id}                                -> user_resource::render_POST
//   PUT     /users/{id}                                -> user_resource::render_PUT
//   ANY     /family/*  (family=true: /family and below) -> handling_multiple_resource::render
//   ANY     /with_regex_[0-9]+                         -> handling_multiple_resource::render (regex path)
//   ANY     /url/with/{arg1}/and/{arg2}                -> url_args_resource::render
//   ANY     /url/with/parametric/args/{arg1|[0-9]+}/and/{arg2|[A-Z]+} -> url_args_resource::render
//   GET     /readonly                                  -> read_only_resource::render_GET (disallow_all + set_allowing("GET"))
//   GET     /static/*  (family=true, STATIC FILES)     -> static_resource::render_GET (file_response)
//   (no WebSocket support in 0.19.0)

#include <memory>
#include <string>

#include <httpserver.hpp>

using namespace httpserver;  // NOLINT

class hello_world_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render(const http_request&) {
        return std::shared_ptr<http_response>(new string_response("Hello, World!"));
    }
};

class user_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render_GET(const http_request& req) {
        return std::shared_ptr<http_response>(new string_response("user " + std::string(req.get_arg("id"))));
    }
    std::shared_ptr<http_response> render_POST(const http_request&) {
        return std::shared_ptr<http_response>(new string_response("updated", 200));
    }
    std::shared_ptr<http_response> render_PUT(const http_request&) {
        return std::make_shared<string_response>("replaced", 200);
    }
};

class handling_multiple_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render(const http_request& req) {
        return std::shared_ptr<http_response>(new string_response("Your URL: " + std::string(req.get_path())));
    }
};

class url_args_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render(const http_request& req) {
        return std::shared_ptr<http_response>(new string_response(
            "ARGS: " + std::string(req.get_arg("arg1")) + " and " + std::string(req.get_arg("arg2"))));
    }
};

class read_only_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render_GET(const http_request&) {
        return std::shared_ptr<http_response>(new string_response("ro"));
    }
};

class static_resource : public http_resource {
 public:
    std::shared_ptr<http_response> render_GET(const http_request& req) {
        return std::shared_ptr<http_response>(new file_response("./public" + std::string(req.get_path()), 200, "text/plain"));
    }
};

int main() {
    webserver ws = create_webserver(8080);

    hello_world_resource hwr;
    ws.register_resource("/hello", &hwr);

    user_resource ur;
    ws.register_resource("/users/{id}", &ur);

    handling_multiple_resource hmr;
    ws.register_resource("/family", &hmr, true);
    ws.register_resource("/with_regex_[0-9]+", &hmr);

    url_args_resource uar;
    ws.register_resource("/url/with/{arg1}/and/{arg2}", &uar);
    ws.register_resource("/url/with/parametric/args/{arg1|[0-9]+}/and/{arg2|[A-Z]+}", &uar);

    read_only_resource ro;
    ro.disallow_all();
    ro.set_allowing("GET", true);
    ws.register_resource("/readonly", &ro);

    auto* files = new static_resource();
    files->disallow_all();
    files->set_allowing(MHD_HTTP_METHOD_GET, true);
    ws.register_resource("/static", files, true);

    ws.start(true);
    return 0;
}
