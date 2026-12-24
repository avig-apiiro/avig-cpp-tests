// served v1.6.0 — declarations only; routes are registered in users_routes.cpp.
// Expected endpoints: none in this file (see users_routes.cpp).

#pragma once

#include <served/multiplexer.hpp>
#include <served/methods_handler.hpp>   // served::served_req_handler = std::function<void(response &, const request &)>

#include <string>

class account_controller
{
public:
	explicit account_controller(std::string greeting) : _greeting(std::move(greeting)) {}

	void list(served::response & res, const served::request & req);
	void show(served::response & res, const served::request & req);
	void remove(served::response & res, const served::request & req);

private:
	std::string _greeting;
};

// Function object used directly as a handler
struct health_handler
{
	void operator()(served::response & res, const served::request & req) const;
};

// Handler factory
served::served_req_handler make_echo_handler(const std::string & prefix);

// Cross-file registration helper: takes the multiplexer by reference
void register_user_routes(served::multiplexer & mux);
