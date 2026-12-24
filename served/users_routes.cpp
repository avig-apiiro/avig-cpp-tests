// served v1.6.0 — routes registered from a helper that receives the multiplexer by reference.
// The final path depends on the multiplexer passed in by the caller (main.cpp passes a mux with NO base path).
//
// Expected endpoints:
//   GET    /accounts                    -> account_controller::list     (std::bind member-function pointer)
//   GET    /accounts/{id:[0-9]+}        -> account_controller::show     (lambda capturing controller, forwards to member)
//   DELETE /accounts/{id:[0-9]+}        -> account_controller::remove   (std::bind with placeholders)
//   GET    /health                      -> health_handler::operator()   (functor instance)
//   POST   /echo                        -> make_echo_handler("echo")    (factory returning served_req_handler)
//   PUT    /echo                        -> make_echo_handler("echo")    (same factory, via stored methods_handler &)
//   GET    /v1/items/{item}             -> lambda                       (path built by std::string concatenation)
//   TRACE  /v1/items/{item}             -> lambda                       (.method(served::method::TRACE, ...))

#include "users_routes.hpp"

#include <served/methods.hpp>

#include <functional>
#include <memory>

using namespace std::placeholders;

namespace {
const std::string kItemsBase = "/v1/items";
}

void account_controller::list(served::response & res, const served::request &)
{
	res << _greeting << ": all accounts";
}

void account_controller::show(served::response & res, const served::request & req)
{
	res << _greeting << ": account " << req.params["id"];
}

void account_controller::remove(served::response & res, const served::request & req)
{
	res << "removed " << req.params["id"];
}

void health_handler::operator()(served::response & res, const served::request &) const
{
	res << "ok";
}

served::served_req_handler make_echo_handler(const std::string & prefix)
{
	return [prefix](served::response & res, const served::request & req) {
		res << prefix << ": " << req.body();
	};
}

void register_user_routes(served::multiplexer & mux)
{
	// Controller instance must outlive the server; handlers only store a std::function.
	static auto controller = std::make_shared<account_controller>("hi");

	// Member function via std::bind
	mux.handle("/accounts/{id:[0-9]+}")
		.get([](served::response & res, const served::request & req) {
			controller->show(res, req);
		})
		.del(std::bind(&account_controller::remove, controller, _1, _2));

	mux.handle("/accounts")
		.get(std::bind(&account_controller::list, controller.get(), std::placeholders::_1, std::placeholders::_2));

	// Functor
	mux.handle("/health").get(health_handler{});

	// methods_handler & kept in a variable, methods attached in separate statements
	served::methods_handler & echo = mux.handle("/echo");
	echo.post(make_echo_handler("echo"));
	echo.put(make_echo_handler("echo"));

	// Non-literal path
	mux.handle(kItemsBase + "/{item}")
		.get([](served::response & res, const served::request & req) {
			res << "item " << req.params["item"];
		})
		.method(served::method::TRACE, [](served::response & res, const served::request & req) {
			res << req.url().URI();
		});
}
