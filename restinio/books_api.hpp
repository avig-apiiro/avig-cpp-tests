// RESTinio v0.7.10 — class-based handler ("controller") + registration helper used from another file.
//
// The routes are registered by register_books_routes(), which is CALLED from express_routes.cpp with
// prefix "/api/v1" (string concatenation). Expected endpoints once that call is resolved:
//
//   GET    /api/v1/books                    -> books_handler_t::on_books_list
//   POST   /api/v1/books                    -> books_handler_t::on_new_book
//   GET    /api/v1/books/:booknum(\d+)      -> books_handler_t::on_book_get
//   PUT    /api/v1/books/:booknum(\d+)      -> books_handler_t::on_book_update
//   DELETE /api/v1/books/:booknum(\d+)      -> books_handler_t::on_book_delete
//   GET    /api/v1/books/author/:author     -> books_handler_t::on_author_get
//   PATCH  /api/v1/books/:booknum(\d+)      -> books_handler_t::on_book_patch      (add_handler + http_method_patch())
//   <all except GET,POST> /api/v1/books     -> lambda method_not_allowed            (none_of_methods)
//
// Without the call site, a single-file pass sees only the suffixes ("/books", ...) and an unknown `prefix`.

#pragma once

#include <restinio/core.hpp>

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace shop
{

namespace rr = restinio::router;
using router_t = rr::express_router_t<>;

class books_handler_t
{
public:
	auto on_books_list( const restinio::request_handle_t & req, rr::route_params_t ) const
	{
		return req->create_response().set_body( "list" ).done();
	}

	auto on_new_book( const restinio::request_handle_t & req, rr::route_params_t )
	{
		m_titles.emplace_back( req->body() );
		return req->create_response( restinio::status_created() ).done();
	}

	auto on_book_get( const restinio::request_handle_t & req, rr::route_params_t params )
	{
		const auto booknum = restinio::cast_to< std::uint32_t >( params[ "booknum" ] );
		return req->create_response().set_body( std::to_string( booknum ) ).done();
	}

	auto on_book_update( const restinio::request_handle_t & req, rr::route_params_t params )
	{
		const auto booknum = restinio::cast_to< std::uint32_t >( params[ "booknum" ] );
		return req->create_response().set_body( "updated " + std::to_string( booknum ) ).done();
	}

	auto on_book_delete( const restinio::request_handle_t & req, rr::route_params_t params )
	{
		return req->create_response().set_body( "deleted" ).done();
	}

	auto on_author_get( const restinio::request_handle_t & req, rr::route_params_t params )
	{
		auto author = restinio::utils::unescape_percent_encoding( params[ "author" ] );
		return req->create_response().set_body( author ).done();
	}

	restinio::request_handling_status_t on_book_patch( const restinio::request_handle_t & req, rr::route_params_t params );

private:
	std::vector< std::string > m_titles;
};

// Registration helper taking the router by reference — the common cross-file pattern.
inline void register_books_routes( router_t & router, const std::string & prefix, std::shared_ptr< books_handler_t > handler )
{
	// The "by" helper from the upstream samples: binds a member-function pointer to the shared handler object.
	auto by = [ &handler ]( auto method ) {
		using namespace std::placeholders;
		return std::bind( method, handler, _1, _2 );
	};

	auto method_not_allowed = []( const auto & req, auto ) {
		return req->create_response( restinio::status_method_not_allowed() ).connection_close().done();
	};

	const std::string books = prefix + "/books";

	router.http_get( books, by( &books_handler_t::on_books_list ) );
	router.http_post( books, by( &books_handler_t::on_new_book ) );
	router.add_handler(
		restinio::router::none_of_methods( restinio::http_method_get(), restinio::http_method_post() ),
		books,
		method_not_allowed );

	router.http_get( books + R"(/:booknum(\d+))", by( &books_handler_t::on_book_get ) );
	router.http_put( books + R"(/:booknum(\d+))", by( &books_handler_t::on_book_update ) );
	router.http_delete( books + R"(/:booknum(\d+))", by( &books_handler_t::on_book_delete ) );

	// There is no http_patch() helper: PATCH (and OPTIONS, TRACE, ...) go through add_handler().
	router.add_handler( restinio::http_method_patch(), books + R"(/:booknum(\d+))", by( &books_handler_t::on_book_patch ) );

	router.http_get( books + "/author/:author", by( &books_handler_t::on_author_get ) );
}

} /* namespace shop */
