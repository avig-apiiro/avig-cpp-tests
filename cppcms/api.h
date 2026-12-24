// CppCMS 2.0.3 - handler class declared in a header; routes are registered in api.cpp.
//
// Expected endpoints: none registered in this file (see api.cpp). Handlers declared here:
//   api_v1::list_items, api_v1::get_item, api_v1::create_item, api_v1::replace_item, api_v1::delete_item,
//   api_v1::stats, internal_app::reindex

#pragma once

#include <cppcms/application.h>
#include <cppcms/service.h>
#include <string>

namespace shop {

class internal_app : public cppcms::application {
public:
    explicit internal_app(cppcms::service &srv);
    void reindex();
};

class api_v1 : public cppcms::application {
public:
    explicit api_v1(cppcms::service &srv);

    void list_items();
    void get_item(int id);
    void create_item();
    void replace_item(int id);
    void delete_item(int id);
    void stats(std::string section, std::string format);

private:
    internal_app internal_;
};

// Registration helper: attaches api_v1 to any parent application.
void mount_api(cppcms::application &parent);

} // shop
