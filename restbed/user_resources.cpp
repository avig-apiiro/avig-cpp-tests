// Restbed 5.0.0 (also valid for 4.8). Routes are registered here but published from main.cpp's Service via
// register_user_routes(service); the "/api/v1" prefix comes from Settings::set_root in main.cpp.
//
// Expected endpoints (METHOD path -> handler), with the root from main.cpp applied:
//   GET    /api/v1/users             -> demo::UserCollectionResource::list_users   (std::bind member function)
//   POST   /api/v1/users             -> demo::UserCollectionResource::create_user  (lambda capturing this)
//   GET    /api/v1/users/{user_id}   -> demo::UserResource::get_user               (path = default ctor arg "/users" + suffix)
//   PATCH  /api/v1/users/{user_id}   -> demo::UserResource::patch_user             (lambda forwarding to member)
//   GET    /api/v1/users/search      -> demo::search_users                         (factory function, &free_function)
//
// Without main.cpp (single-file view) the paths are /users, /users/{user_id}, /users/search.

#include "user_resources.hpp"

#include <functional>
#include <corvusoft/restbed/request.hpp>
#include <corvusoft/restbed/status_code.hpp>

using std::bind;
using std::string;
using std::shared_ptr;
using std::make_shared;
using std::placeholders::_1;
using restbed::Session;
using restbed::Resource;
using restbed::Service;

namespace demo
{
    namespace
    {
        void search_users( const shared_ptr< Session > session )
        {
            const auto query = session->get_request( )->get_query_parameter( "q" );
            session->close( restbed::OK, "[\"" + query + "\"]" );
        }
    }

    UserCollectionResource::UserCollectionResource( void )
    {
        set_path( "/users" );
        set_method_handler( "GET", bind( &UserCollectionResource::list_users, this, _1 ) );
        set_method_handler( "POST", [ this ]( const shared_ptr< Session > session )
        {
            create_user( session );
        } );
    }

    void UserCollectionResource::list_users( const shared_ptr< Session > session )
    {
        session->close( restbed::OK, "[]" );
    }

    void UserCollectionResource::create_user( const shared_ptr< Session > session )
    {
        session->close( restbed::CREATED );
    }

    UserResource::UserResource( const string& base )
    {
        this->set_path( base + "/{user_id: [0-9]+}" );
        this->set_method_handler( "GET", std::bind( &UserResource::get_user, this, std::placeholders::_1 ) );
        this->set_method_handler( "PATCH", [ this ]( const shared_ptr< Session > session )
        {
            patch_user( session );
        } );
    }

    void UserResource::get_user( const shared_ptr< Session > session )
    {
        session->close( restbed::OK, session->get_request( )->get_path_parameter( "user_id" ) );
    }

    void UserResource::patch_user( const shared_ptr< Session > session )
    {
        session->close( restbed::NO_CONTENT );
    }

    shared_ptr< Resource > make_user_search_resource( void )
    {
        auto resource = make_shared< Resource >( );
        resource->set_path( "/users/search" );
        resource->set_method_handler( "GET", &search_users );
        return resource;
    }

    void register_user_routes( Service& service )
    {
        service.publish( make_shared< UserCollectionResource >( ) );
        service.publish( make_shared< UserResource >( ) );
        service.publish( make_user_search_resource( ) );
    }
}
