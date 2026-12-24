// served v1.6.0 — base-path multiplexer (the only "prefix/group" mechanism served has), class owning a mux member,
// pointer receiver, and a second server on another port.
//
// The base path is a constructor argument: served::multiplexer(const std::string & base_path).
// It is prepended to every pattern registered on that multiplexer; it is compiled with the same segment
// syntax, so it may itself contain {var} / {var:regex} segments.
//
// Expected endpoints:
//   GET    /api/v2/tenants/{tenant}/orders            -> orders_service::list_orders   (member fn via lambda capturing this)
//   POST   /api/v2/tenants/{tenant}/orders            -> orders_service::create_order  (member fn via std::bind)
//   GET    /api/v2/tenants/{tenant}/orders/{id:\d+}   -> lambda
//   DELETE /api/v2/tenants/{tenant}/orders/{id:\d+}   -> lambda
//   GET    /admin/stats                               -> lambda  (admin mux, pointer receiver, base path "/admin")
//   (none)                                            -> no websocket, no static-file mount in served

#include <served/served.hpp>

#include <functional>
#include <memory>
#include <thread>

class orders_service
{
public:
	orders_service()
		: _mux("/api/v2/tenants/{tenant}")   // base path ("versioning"/prefix) — needed to compute the full path
	{
		_mux.handle("/orders/{id:\\d+}")
			.get([](served::response & res, const served::request & req) {
				res << "tenant " << req.params["tenant"] << " order " << req.params["id"];
			})
			.del([](served::response & res, const served::request & req) {
				res << "deleted " << req.params["id"];
			});

		_mux.handle("/orders")
			.get([this](served::response & res, const served::request & req) { list_orders(res, req); })
			.post(std::bind(&orders_service::create_order, this, std::placeholders::_1, std::placeholders::_2));
	}

	served::multiplexer & mux() { return _mux; }

private:
	void list_orders(served::response & res, const served::request & req)
	{
		res << "orders of " << req.params["tenant"];
	}

	void create_order(served::response & res, const served::request & req)
	{
		res.set_status(201);
		res << req.body();
	}

	served::multiplexer _mux;
};

int run_api_v2()
{
	orders_service orders;

	auto admin = std::make_unique<served::multiplexer>("/admin");
	admin->handle("/stats")
		.get([](served::response & res, const served::request &) {
			res << "{\"uptime\":1}";
		});

	// One server per multiplexer; a multiplexer cannot be mounted inside another.
	served::net::server admin_server("127.0.0.1", "9001", *admin, false);
	admin_server.run(2, false);   // non-blocking

	served::net::server api_server("0.0.0.0", "9000", orders.mux());
	api_server.run(8);            // blocking

	admin_server.stop();
	return 0;
}
