// cpprestsdk (Casablanca) v2.10.19 — cross-file wiring: the listener URIs (and therefore every route prefix)
// for the handlers in users_controller.cpp are decided here, from a runtime address plus hard-coded path segments.
//
// Expected endpoints (resolved only by combining this file with users_controller.cpp):
//   GET|POST|PUT|DELETE|HEAD /v1/users/*  -> svc::UsersController::{handleGet,handlePost,handlePut,handleDelete,handleHead}
//   GET|POST                 /admin/*     -> svc::AdminHandler::{handle_get,handle_post}

#include "users_controller.h"

#include <cstdlib>
#include <iostream>
#include <memory>

using namespace web;

std::unique_ptr<svc::AdminHandler> g_admin;

static void on_initialize(const utility::string_t& address)
{
    // BlackJack sample idiom: base address + uri_builder::append_path
    uri_builder admin_uri(address);
    admin_uri.append_path(U("admin"));
    g_admin = std::make_unique<svc::AdminHandler>(admin_uri.to_uri().to_string());
    g_admin->open().wait();
}

int main()
{
    const char* env_port = std::getenv("PORT");
    utility::string_t address = U("http://0.0.0.0:");
    address.append(env_port ? utility::conversions::to_string_t(env_port) : U("6502"));

    on_initialize(address);

    svc::UsersController users;
    users.setEndpoint(address + U("/v1/users"));
    users.accept().wait();

    std::cout << "listening; press ENTER to stop" << std::endl;
    std::string line;
    std::getline(std::cin, line);

    users.shutdown().wait();
    g_admin->close().wait();
    return 0;
}
