// served (meltwater/served, now MeltwaterArchive/served) — API as of tag v1.6.0 / master 2eb36b8 (Aug 2019, archived).
//
// Expected endpoints registered in THIS file (mux has no base path):
//   GET     /hello                                   -> lambda (inline)
//   GET     /users/{id}                              -> lambda
//   GET     /users/{id:\d+}                          -> lambda              (regex segment; C++ literal "{id:\\d+}"; shadowed at runtime by /users/{id})
//   GET     /handlers/{id}/{number:[0-9]+}           -> lambda
//   POST    /handlers/{id}/{number:[0-9]+}           -> lambda
//   PATCH   /handlers/{id}/{number:[0-9]+}           -> lambda              (.method(served::method::PATCH, ...))
//   GET     /customers/{id}                          -> lambda
//   PUT     /customers/{id}                          -> lambda
//   DELETE  /customers/{id}                          -> lambda              (.del(...))
//   HEAD    /customers/{id}                          -> lambda              (.head(...))
//   OPTIONS /customers/{id}                          -> lambda              (.method(served::method::OPTIONS, ...))
//   GET     /customers                               -> list_customers      (free function)
//   POST    /customers                               -> create_customer     (free function, &-address form)
//   GET     /files/{}                                -> lambda              (anonymous variable = single-segment wildcard)
//   GET     /exact/{end:}                            -> lambda              (empty regex: matches only "/exact/" — terminator)
//   GET     /static/                                 -> lambda              (trailing '/' = empty segment: prefix wildcard /static/**)
//   GET     /endpoints                               -> mux.get_endpoint_list_handler_YAML()  (handler factory)
//   (none)  /no-methods                              -> handle() with no method call: path registered, every method -> 405
//   + register_user_routes(mux)  (users_routes.cpp):  see that file
//
// Not routes (middleware / plugins): use_before, use_after, use_wrapper.
// No websocket API exists in served. No static-file mount exists (plugin::file_server is commented out / "NOT IMPLEMENTED").

#include <served/served.hpp>      // pulls in served/net/server.hpp + served/multiplexer.hpp
#include <served/plugins.hpp>     // served::plugin::access_log
#include <served/methods.hpp>     // served::method enum (GET, POST, HEAD, PUT, DELETE, OPTIONS, TRACE, CONNECT, BREW, PATCH)
#include <served/status.hpp>
#include <served/request_error.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>

#include "users_routes.hpp"

static void list_customers(served::response & res, const served::request &)
{
	res << "list customers";
}

static void create_customer(served::response & res, const served::request & req)
{
	res.set_status(201);
	res << "created: " << req.body();
}

int main(int, char const**)
{
	served::multiplexer mux;

	// ---- middleware (NOT routes) ----
	mux.use_before([](served::response &, served::request & req) {
		std::cout << "request: " << req.url().URI() << std::endl;
	});
	mux.use_after(served::plugin::access_log);
	mux.use_wrapper([](served::response & res, served::request &, std::function<void()> next) {
		auto start = std::chrono::steady_clock::now();
		next();
		auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
		res.set_header("X-Elapsed-Us", std::to_string(us));
	});

	// ---- routes registered in another file through a helper taking the mux by reference ----
	// Registered first: dispatch is first-registered-prefix-match, so more specific patterns go first.
	register_user_routes(mux);

	// GET /hello
	mux.handle("/hello")
		.get([](served::response & res, const served::request &) {
			res << "Hello world!";
		});

	// Named variable segment
	mux.handle("/users/{id}")
		.get([](served::response & res, const served::request & req) {
			res << "User: " << req.params["id"];
		});

	// Regex segment {name:regex}
	mux.handle("/users/{id:\\d+}")
		.get([](served::response & res, const served::request & req) {
			res << "id: " << req.params["id"];
		});

	// Daisy-chained methods, incl. a method with no shortcut (PATCH)
	mux.handle("/handlers/{id}/{number:[0-9]+}")
		.get([](served::response & res, const served::request & req) {
			res << "id: " << req.params["id"] << ", number: " << req.params["number"];
		})
		.post([](served::response & res, const served::request & req) {
			res << "posted: " << req.body();
		})
		.method(served::method::PATCH, [](served::response & res, const served::request & req) {
			res << "patched: " << req.body();
		});

	// Second argument of handle() is an optional "info" summary (shown by get_endpoint_list), not a method.
	mux.handle("/customers/{id}", "A single customer")
		.get([](served::response & res, const served::request & req) {
			res << "read customer " << req.params["id"];
		})
		.put([](served::response & res, const served::request & req) {
			res << "update customer " << req.params["id"];
		})
		.del([](served::response & res, const served::request & req) {
			res << "delete customer " << req.params["id"];
		})
		.head([](served::response &, const served::request &) {
		})
		.method(served::method::OPTIONS, [](served::response & res, const served::request &) {
			res.set_header("Allow", "GET, PUT, DELETE, HEAD, OPTIONS");
		});

	// Free functions as handlers (implicitly converted to std::function)
	mux.handle("/customers")
		.get(list_customers)
		.post(&create_customer);

	// Anonymous variable: wildcard for exactly one non-empty segment, nothing captured
	mux.handle("/files/{}")
		.get([](served::response & res, const served::request & req) {
			res << "file under " << req.url().path();
		});

	// Empty regex: only matches an empty trailing segment, i.e. "/exact/"
	mux.handle("/exact/{end:}")
		.get([](served::response & res, const served::request &) {
			res << "exact";
		});

	// Trailing slash = empty matcher: matches /static/ and anything below it
	mux.handle("/static/")
		.get([](served::response & res, const served::request & req) {
			res << "would serve " << req.url().path();   // served has no built-in static file server
		});

	// Handler produced by a factory method of the multiplexer
	mux.handle("/endpoints").get(mux.get_endpoint_list_handler_YAML());

	// Path registered with no methods: matched but every method returns 405
	mux.handle("/no-methods");

	served::net::server server("0.0.0.0", "8123", mux);
	server.set_read_timeout(5000);
	server.set_write_timeout(5000);
	server.set_max_request_bytes(1024 * 1024);
	server.run(10);   // 10 threads, blocking

	return EXIT_SUCCESS;
}
