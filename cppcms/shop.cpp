// CppCMS 2.0.3 - application class with every url_dispatcher registration form, plus sub-applications
// via attach(...) / add(...). shop_app is mounted at SCRIPT_NAME "/shop" in main.cpp (config.js script_names).
//
// Regexes are matched with regex_match (whole PATH_INFO), first registered match wins, method match is exact
// and case-sensitive when the method string is only [A-Z], otherwise the method string is itself a regex.
//
// Expected endpoints (this file):
//   ANY       /shop                                  -> shop_app::home
//   ANY       /shop/product/(\d+)                    -> shop_app::product            (group 1 -> std::string)
//   ANY       /shop/category/(\w+)/page/(\d+)        -> shop_app::category           (groups 1,2)
//   ANY       /shop/checkout                         -> shop_app::checkout           (method checked by hand inside: POST)
//   GET       /shop/cart                             -> shop_app::show_cart
//   POST      /shop/cart/add/(\d+)/(\d+)             -> shop_app::add_to_cart        (groups 1,2 -> int,int)
//   PUT|PATCH /shop/cart/item/(\d+)                  -> shop_app::update_item        (method regex "(PUT|PATCH)")
//   DELETE    /shop/cart/item/(\d+)                  -> shop_app::remove_item        (booster::regex path)
//   ANY       /shop/search(/(.*))?   (case-insens.)  -> shop_app::search             (booster::regex icase, group 2)
//   ANY       /shop/orders/(\d+)                     -> shop_app::order              (map() without method)
//   ANY       /shop/legacy/(.*)                      -> shop_app::legacy             (assign_generic, gets booster::cmatch)
//   ANY       /shop/health                           -> lambda
//   ANY       /shop/echo/(.+)                        -> lambda(std::string)          (group 1)
//   GET       /shop/version                          -> lambda (map_generic, returns bool)
//   ANY       /shop/status                           -> write_status (free function via std::bind)
//   GET       /shop/robots.txt                       -> hand-written check in shop_app::main (not a dispatcher route)
//   GET       /shop/reviews                          -> reviews_app::list            (attach, 5-arg form)
//   POST      /shop/reviews/new                      -> reviews_app::create
//   GET       /shop/reviews/(\d+)                    -> reviews_app::show
//   ANY       /shop/account/profile                  -> account_app::profile         (add, member sub-app)
//   POST      /shop/account/login                    -> account_app::login
//   ...       /shop/api/v1/...                       -> api_v1 (see api.cpp, mounted by mount_api())
//   ANY       /shop/.*                               -> shop_app::not_found          (catch-all, registered last)

#include <cppcms/application.h>
#include <cppcms/applications_pool.h>
#include <cppcms/service.h>
#include <cppcms/http_request.h>
#include <cppcms/http_response.h>
#include <cppcms/url_dispatcher.h>
#include <cppcms/url_mapper.h>
#include <cppcms/form.h>
#include <booster/regex.h>
#include <functional>
#include <string>

#include "api.h"

namespace shop {

// NOT a route: cppcms::form::add(widget) has the same name as application::add(app, ...).
struct review_form : public cppcms::form {
    cppcms::widgets::textarea body;
    cppcms::widgets::submit send;
    review_form()
    {
        add(body);
        add(send);
    }
};

static void write_status(cppcms::application &app)
{
    app.response().out() << "status: up";
}

class reviews_app : public cppcms::application {
public:
    reviews_app(cppcms::service &srv) : cppcms::application(srv)
    {
        dispatcher().map("GET", "", &reviews_app::list, this);
        dispatcher().map("POST", "/new", &reviews_app::create, this);
        dispatcher().map("GET", "/(\\d+)", &reviews_app::show, this, 1);
        mapper().assign("{1}");
        mapper().assign("");
    }
    void list()
    {
        response().out() << "reviews";
    }
    void create()
    {
        review_form form;
        form.load(context());
        response().out() << "created";
    }
    void show(int id)
    {
        response().out() << "review " << id;
    }
};

class account_app : public cppcms::application {
public:
    account_app(cppcms::service &srv) : cppcms::application(srv)
    {
        dispatcher().assign("/profile", &account_app::profile, this);
        dispatcher().map("POST", "/login", &account_app::login, this);
    }
    void profile()
    {
        response().out() << "profile";
    }
    void login()
    {
        response().out() << "login";
    }
};

class shop_app : public cppcms::application {
public:
    shop_app(cppcms::service &srv) :
        cppcms::application(srv),
        account_(srv)
    {
        // assign(regex, &C::m, this [, group...]) - any HTTP method, handler args are std::string
        dispatcher().assign("", &shop_app::home, this);
        mapper().assign("");
        dispatcher().assign("/product/(\\d+)", &shop_app::product, this, 1);
        mapper().assign("product", "/product/{1}");
        dispatcher().assign("/category/(\\w+)/page/(\\d+)", &shop_app::category, this, 1, 2);
        dispatcher().assign("/checkout", &shop_app::checkout, this);

        // map([method,] regex, &C::m, this [, group...]) - typed args parsed from groups
        dispatcher().map("GET", "/cart", &shop_app::show_cart, this);
        dispatcher().map("POST", "/cart/add/(\\d+)/(\\d+)", &shop_app::add_to_cart, this, 1, 2);
        dispatcher().map("(PUT|PATCH)", "/cart/item/(\\d+)", &shop_app::update_item, this, 1);
        dispatcher().map("DELETE", booster::regex("/cart/item/(\\d+)"), &shop_app::remove_item, this, 1);
        dispatcher().map(booster::regex("/search(/(.*))?", booster::regex::icase), &shop_app::search, this, 2);
        dispatcher().map("/orders/(\\d+)", &shop_app::order, this, 1);

        // assign_generic(regex, &C::m, this) - handler receives booster::cmatch
        dispatcher().assign_generic("/legacy/(.*)", &shop_app::legacy, this);

        // Callables: lambdas, std::bind of a free function (handler types are std::function)
        dispatcher().assign("/health", [this]() {
            response().out() << "ok";
        });
        dispatcher().assign("/echo/(.+)", [this](std::string value) {
            response().out() << value;
        }, 1);
        dispatcher().map_generic("GET", booster::regex("/version"),
            [](cppcms::application &app, booster::cmatch const &) {
                app.response().out() << "2.0.3";
                return true;
            });
        dispatcher().assign("/status", std::bind(&write_status, std::ref(*this)));

        // Sub-applications.
        // attach(new App(srv), mapper_name, mapper_url, dispatch_regex, group): owned child, mounted at regex,
        // the selected group is what the child's dispatcher sees.
        attach(new reviews_app(srv), "reviews", "/reviews{1}", "/reviews((/.*)?)", 1);
        // add(member, dispatch_regex, group): non-owned child (data member).
        add(account_, "/account((/.*)?)", 1);
        // Cross-file helper (api.cpp) that attaches api_v1 under /api/v1.
        mount_api(*this);

        dispatcher().assign(".*", &shop_app::not_found, this);

        // URL GENERATION ONLY (not routing): root prefix for url("...") links.
        mapper().root(settings().get<std::string>("shop.root"));
    }

    // Overriding main(): requests can be handled by hand before/without the dispatcher.
    void main(std::string url) override
    {
        if (url == "/robots.txt" && request().request_method() == "GET") {
            response().out() << "User-agent: *\n";
            return;
        }
        cppcms::application::main(url);
    }

    void home()
    {
        response().out() << "<a href='" << url("product", 7) << "'>7</a>";
    }
    void product(std::string id)
    {
        response().out() << "product " << id;
    }
    void category(std::string name, std::string page)
    {
        response().out() << name << " " << page;
    }
    void checkout()
    {
        if (request().request_method() == "POST") {
            response().out() << "placed";
        }
        else {
            response().status(405);
        }
    }
    void show_cart()
    {
        response().out() << "cart";
    }
    void add_to_cart(int product_id, int quantity)
    {
        response().out() << product_id << "x" << quantity;
    }
    void update_item(int item_id)
    {
        response().out() << "updated " << item_id;
    }
    void remove_item(int item_id)
    {
        response().out() << "removed " << item_id;
    }
    void search(std::string const &query)
    {
        response().out() << "search " << query;
    }
    void order(long order_id)
    {
        response().out() << "order " << order_id;
    }
    void legacy(booster::cmatch const &m)
    {
        response().out() << "legacy " << m[1];
    }
    void not_found()
    {
        response().status(404);
    }

private:
    account_app account_;
};

} // shop

booster::shared_ptr<cppcms::application_specific_pool> make_shop_pool()
{
    return cppcms::create_pool<shop::shop_app>();
}
