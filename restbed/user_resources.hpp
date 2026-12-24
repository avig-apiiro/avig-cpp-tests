// Restbed 5.0.0 (also valid for 4.8). Class-based resources: subclasses of restbed::Resource that register their own
// path and method handlers in the constructor. Definitions and publishing live in user_resources.cpp.
//
// Expected endpoints: none registered in this file. The default argument below ("/users") is part of the path
// computed in user_resources.cpp, so the analyzer needs this header to resolve UserResource's route.

#pragma once

#include <memory>
#include <string>
#include <corvusoft/restbed/resource.hpp>
#include <corvusoft/restbed/service.hpp>
#include <corvusoft/restbed/session.hpp>

namespace demo
{
    class UserCollectionResource : public restbed::Resource
    {
        public:
            UserCollectionResource( void );

        private:
            void list_users( const std::shared_ptr< restbed::Session > session );
            void create_user( const std::shared_ptr< restbed::Session > session );
    };

    class UserResource : public restbed::Resource
    {
        public:
            explicit UserResource( const std::string& base = "/users" );

        private:
            void get_user( const std::shared_ptr< restbed::Session > session );
            void patch_user( const std::shared_ptr< restbed::Session > session );
    };

    std::shared_ptr< restbed::Resource > make_user_search_resource( void );

    void register_user_routes( restbed::Service& service );
}
