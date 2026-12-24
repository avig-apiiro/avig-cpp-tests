// Shape of OpenAPI Generator "cpp-restbed-server" output (openapi-generator master, Dec 2026; sample
// samples/server/petstore/cpp-restbed/generated/3_0/api/PetApi.{h,cpp}), condensed into one file.
// Real output splits this into api/PetApi.h (class declarations, default ctor arg "/v2") and api/PetApi.cpp
// (constructors calling set_path / set_method_handler). One Resource subclass per distinct path; every HTTP method
// on that path is a set_method_handler call in the same constructor ("x-codegen-other-methods").
// Generated code includes <corvusoft/restbed/...> headers, not the <restbed> umbrella header.
//
// Expected endpoints (METHOD path -> handler), with Settings root left at its default "/":
//   POST    /v2/pet                         -> PetApiResources::PetResource::handler_POST_internal -> handler_POST -> handler_POST_func
//   PUT     /v2/pet                         -> PetApiResources::PetResource::handler_PUT_internal  -> handler_PUT  -> handler_PUT_func
//   DELETE  /v2/pet/{petId}                 -> PetApiResources::PetPetIdResource::handler_DELETE_internal
//   GET     /v2/pet/{petId}                 -> PetApiResources::PetPetIdResource::handler_GET_internal -> handler_GET,
//                                              which main() overrides in MyPetPetIdResource (published via setResource)
//   POST    /v2/pet/{petId}                 -> PetApiResources::PetPetIdResource::handler_POST_internal
//   GET     /v2/pet/findByStatus            -> PetApiResources::PetFindByStatusResource::handler_GET_internal
//   POST    /v2/pet/{petId}/uploadImage     -> PetApiResources::PetPetIdUploadImageResource::handler_POST_internal
// Business logic for POST /v2/pet is the lambda main() assigns to petResource->handler_POST_func.

#include <memory>
#include <string>
#include <utility>
#include <exception>
#include <functional>
#include <vector>

#include <corvusoft/restbed/session.hpp>
#include <corvusoft/restbed/resource.hpp>
#include <corvusoft/restbed/request.hpp>
#include <corvusoft/restbed/service.hpp>
#include <corvusoft/restbed/settings.hpp>

namespace org {
namespace openapitools {
namespace server {
namespace model {
struct Pet { int64_t id = 0; std::string name; };
}
namespace api {

using namespace org::openapitools::server::model;

class  PetApiException: public std::exception
{
public:
    PetApiException(int status_code, std::string what) : m_status(status_code), m_what(std::move(what)) {}
    int getStatus() const { return m_status; }
    const char* what() const noexcept override { return m_what.c_str(); }
private:
    int m_status;
    std::string m_what;
};

// ---------------------------------------------------------------- PetApi.h
namespace PetApiResources {

class  PetResource: public restbed::Resource
{
public:
    PetResource(const std::string& context = "/v2");
    virtual ~PetResource();

    std::function<std::pair<int, std::shared_ptr<Pet>>(
        std::shared_ptr<Pet> & pet)> handler_POST_func =
            [](std::shared_ptr<Pet> &) -> std::pair<int, std::shared_ptr<Pet>>
                { throw PetApiException(501, "Not implemented"); };

    std::function<std::pair<int, std::shared_ptr<Pet>>(
        std::shared_ptr<Pet> & pet)> handler_PUT_func =
            [](std::shared_ptr<Pet> &) -> std::pair<int, std::shared_ptr<Pet>>
                { throw PetApiException(501, "Not implemented"); };

protected:
    virtual std::pair<int, std::shared_ptr<Pet>> handler_POST(std::shared_ptr<Pet> & pet);
    virtual std::pair<int, std::shared_ptr<Pet>> handler_PUT(std::shared_ptr<Pet> & pet);

private:
    void handler_POST_internal(const std::shared_ptr<restbed::Session> session);
    void handler_PUT_internal(const std::shared_ptr<restbed::Session> session);
};

class  PetPetIdResource: public restbed::Resource
{
public:
    PetPetIdResource(const std::string& context = "/v2");
    virtual ~PetPetIdResource();

    std::function<int(
        int64_t & petId, std::string & apiKey)> handler_DELETE_func =
            [](int64_t &, std::string &) -> int
                { throw PetApiException(501, "Not implemented"); };

    std::function<std::pair<int, std::shared_ptr<Pet>>(
        int64_t & petId)> handler_GET_func =
            [](int64_t &) -> std::pair<int, std::shared_ptr<Pet>>
                { throw PetApiException(501, "Not implemented"); };

    std::function<int(
        int64_t & petId, std::string & name, std::string & status)> handler_POST_func =
            [](int64_t &, std::string &, std::string &) -> int
                { throw PetApiException(501, "Not implemented"); };

protected:
    virtual int handler_DELETE(int64_t & petId, std::string & apiKey);
    virtual std::pair<int, std::shared_ptr<Pet>> handler_GET(int64_t & petId);
    virtual int handler_POST(int64_t & petId, std::string & name, std::string & status);

private:
    void handler_DELETE_internal(const std::shared_ptr<restbed::Session> session);
    void handler_GET_internal(const std::shared_ptr<restbed::Session> session);
    void handler_POST_internal(const std::shared_ptr<restbed::Session> session);
};

class  PetFindByStatusResource: public restbed::Resource
{
public:
    PetFindByStatusResource(const std::string& context = "/v2");
    virtual ~PetFindByStatusResource();
private:
    void handler_GET_internal(const std::shared_ptr<restbed::Session> session);
};

class  PetPetIdUploadImageResource: public restbed::Resource
{
public:
    PetPetIdUploadImageResource(const std::string& context = "/v2");
    virtual ~PetPetIdUploadImageResource();
private:
    void handler_POST_internal(const std::shared_ptr<restbed::Session> session);
};

} /* namespace PetApiResources */

class  PetApi
{
public:
    explicit PetApi(std::shared_ptr<restbed::Service> const& restbedService);
    virtual ~PetApi();

    std::shared_ptr<PetApiResources::PetResource> getPetResource();
    std::shared_ptr<PetApiResources::PetPetIdResource> getPetPetIdResource();

    void setResource(std::shared_ptr<PetApiResources::PetResource> resource);
    void setResource(std::shared_ptr<PetApiResources::PetPetIdResource> resource);
    void setResource(std::shared_ptr<PetApiResources::PetFindByStatusResource> resource);
    void setResource(std::shared_ptr<PetApiResources::PetPetIdUploadImageResource> resource);

    virtual void publishDefaultResources();
    virtual std::shared_ptr<restbed::Service> service();

protected:
    std::shared_ptr<PetApiResources::PetResource> m_spPetResource;
    std::shared_ptr<PetApiResources::PetPetIdResource> m_spPetPetIdResource;
    std::shared_ptr<PetApiResources::PetFindByStatusResource> m_spPetFindByStatusResource;
    std::shared_ptr<PetApiResources::PetPetIdUploadImageResource> m_spPetPetIdUploadImageResource;

private:
    std::shared_ptr<restbed::Service> m_service;
};

// ---------------------------------------------------------------- PetApi.cpp
namespace PetApiResources {
PetResource::PetResource(const std::string& context /* = "/v2" */)
{
	this->set_path(context + "/pet");
	this->set_method_handler("POST",
		std::bind(&PetResource::handler_POST_internal, this,
			std::placeholders::_1));
	this->set_method_handler("PUT",
		std::bind(&PetResource::handler_PUT_internal, this,
			std::placeholders::_1));
}

PetResource::~PetResource() = default;

void PetResource::handler_POST_internal(const std::shared_ptr<restbed::Session> session)
{
    auto pet = std::make_shared<Pet>();
    const auto result = handler_POST(pet);
    session->close(result.first, std::to_string(result.second->id));
}

void PetResource::handler_PUT_internal(const std::shared_ptr<restbed::Session> session)
{
    auto pet = std::make_shared<Pet>();
    const auto result = handler_PUT(pet);
    session->close(result.first);
}

std::pair<int, std::shared_ptr<Pet>> PetResource::handler_POST(std::shared_ptr<Pet> & pet)
{
    return handler_POST_func(pet);
}

std::pair<int, std::shared_ptr<Pet>> PetResource::handler_PUT(std::shared_ptr<Pet> & pet)
{
    return handler_PUT_func(pet);
}

PetPetIdResource::PetPetIdResource(const std::string& context /* = "/v2" */)
{
	this->set_path(context + "/pet/{petId: .*}");
	this->set_method_handler("DELETE",
		std::bind(&PetPetIdResource::handler_DELETE_internal, this,
			std::placeholders::_1));
	this->set_method_handler("GET",
		std::bind(&PetPetIdResource::handler_GET_internal, this,
			std::placeholders::_1));
	this->set_method_handler("POST",
		std::bind(&PetPetIdResource::handler_POST_internal, this,
			std::placeholders::_1));
}

PetPetIdResource::~PetPetIdResource() = default;

void PetPetIdResource::handler_DELETE_internal(const std::shared_ptr<restbed::Session> session)
{
    const auto request = session->get_request();
    int64_t petId = request->get_path_parameter("petId", 0L);
    std::string apiKey = request->get_header("api_key", "");
    session->close(handler_DELETE(petId, apiKey));
}

void PetPetIdResource::handler_GET_internal(const std::shared_ptr<restbed::Session> session)
{
    const auto request = session->get_request();
    int64_t petId = request->get_path_parameter("petId", 0L);
    const auto result = handler_GET(petId);
    session->close(result.first, result.second ? result.second->name : "");
}

void PetPetIdResource::handler_POST_internal(const std::shared_ptr<restbed::Session> session)
{
    const auto request = session->get_request();
    int64_t petId = request->get_path_parameter("petId", 0L);
    std::string name = request->get_query_parameter("name", "");
    std::string status = request->get_query_parameter("status", "");
    session->close(handler_POST(petId, name, status));
}

int PetPetIdResource::handler_DELETE(int64_t & petId, std::string & apiKey)
{
    return handler_DELETE_func(petId, apiKey);
}

std::pair<int, std::shared_ptr<Pet>> PetPetIdResource::handler_GET(int64_t & petId)
{
    return handler_GET_func(petId);
}

int PetPetIdResource::handler_POST(int64_t & petId, std::string & name, std::string & status)
{
    return handler_POST_func(petId, name, status);
}

PetFindByStatusResource::PetFindByStatusResource(const std::string& context /* = "/v2" */)
{
	this->set_path(context + "/pet/findByStatus");
	this->set_method_handler("GET",
		std::bind(&PetFindByStatusResource::handler_GET_internal, this,
			std::placeholders::_1));
}

PetFindByStatusResource::~PetFindByStatusResource() = default;

void PetFindByStatusResource::handler_GET_internal(const std::shared_ptr<restbed::Session> session)
{
    session->close(501);
}

PetPetIdUploadImageResource::PetPetIdUploadImageResource(const std::string& context /* = "/v2" */)
{
	this->set_path(context + "/pet/{petId: .*}/uploadImage");
	this->set_method_handler("POST",
		std::bind(&PetPetIdUploadImageResource::handler_POST_internal, this,
			std::placeholders::_1));
}

PetPetIdUploadImageResource::~PetPetIdUploadImageResource() = default;

void PetPetIdUploadImageResource::handler_POST_internal(const std::shared_ptr<restbed::Session> session)
{
    session->close(501);
}

} /* namespace PetApiResources */

PetApi::PetApi(std::shared_ptr<restbed::Service> const& restbedService)
: m_service(restbedService)
{
}

PetApi::~PetApi() {}

std::shared_ptr<PetApiResources::PetResource> PetApi::getPetResource() {
    if (!m_spPetResource) {
        setResource(std::make_shared<PetApiResources::PetResource>());
    }
    return m_spPetResource;
}

std::shared_ptr<PetApiResources::PetPetIdResource> PetApi::getPetPetIdResource() {
    if (!m_spPetPetIdResource) {
        setResource(std::make_shared<PetApiResources::PetPetIdResource>());
    }
    return m_spPetPetIdResource;
}

void PetApi::setResource(std::shared_ptr<PetApiResources::PetResource> resource) {
    m_spPetResource = resource;
    m_service->publish(m_spPetResource);
}

void PetApi::setResource(std::shared_ptr<PetApiResources::PetPetIdResource> resource) {
    m_spPetPetIdResource = resource;
    m_service->publish(m_spPetPetIdResource);
}

void PetApi::setResource(std::shared_ptr<PetApiResources::PetFindByStatusResource> resource) {
    m_spPetFindByStatusResource = resource;
    m_service->publish(m_spPetFindByStatusResource);
}

void PetApi::setResource(std::shared_ptr<PetApiResources::PetPetIdUploadImageResource> resource) {
    m_spPetPetIdUploadImageResource = resource;
    m_service->publish(m_spPetPetIdUploadImageResource);
}

void PetApi::publishDefaultResources() {
    if (!m_spPetResource) {
        setResource(std::make_shared<PetApiResources::PetResource>());
    }
    if (!m_spPetPetIdResource) {
        setResource(std::make_shared<PetApiResources::PetPetIdResource>());
    }
    if (!m_spPetFindByStatusResource) {
        setResource(std::make_shared<PetApiResources::PetFindByStatusResource>());
    }
    if (!m_spPetPetIdUploadImageResource) {
        setResource(std::make_shared<PetApiResources::PetPetIdUploadImageResource>());
    }
}

std::shared_ptr<restbed::Service> PetApi::service() {
    return m_service;
}

} // namespace api
} // namespace server
} // namespace openapitools
} // namespace org

// ---------------------------------------------------------------- user code (main.cpp of a generated server)
using namespace org::openapitools::server::api;
using namespace org::openapitools::server::model;

class MyPetPetIdResource : public PetApiResources::PetPetIdResource
{
protected:
    std::pair<int, std::shared_ptr<Pet>> handler_GET(int64_t & petId) override
    {
        auto pet = std::make_shared<Pet>();
        pet->id = petId;
        return { 200, pet };
    }
};

int main()
{
    auto service = std::make_shared<restbed::Service>();
    PetApi petApi(service);

    auto petResource = petApi.getPetResource();
    petResource->handler_POST_func = [](std::shared_ptr<Pet> & pet) -> std::pair<int, std::shared_ptr<Pet>>
    {
        return { 201, pet };
    };

    petApi.setResource(std::make_shared<MyPetPetIdResource>());
    petApi.publishDefaultResources();

    auto settings = std::make_shared<restbed::Settings>();
    settings->set_port(8080);
    service->start(settings);
    return 0;
}
