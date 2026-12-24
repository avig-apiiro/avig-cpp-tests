// A C++ prefix-routing wrapper over evhttp, with the shape of Bitcoin Core v29-v31
// (src/httpserver.{h,cpp}: RegisterHTTPHandler(prefix, exactMatch, handler), dispatched from one evhttp_set_gencb;
//  src/httprpc.cpp and src/rest.cpp are the callers). Bitcoin Core master has since replaced libevent with its own
//  HTTP server but kept the RegisterHTTPHandler API. libevent 2.1.x/2.2.x.
// evhttp itself only sees a single gencb here. Every route lives in the wrapper's own table, so no evhttp_set_cb call appears.
//
// Expected endpoints (wrapper semantics: exactMatch=true is an == comparison, false is starts_with; matched in registration order):
//   POST    /                        -> handle_rpc lambda -> HTTPReq_JSONRPC   (exact; body rejects non-POST)
//   POST    /wallet/*                -> handle_rpc lambda -> HTTPReq_JSONRPC   (prefix)
//   ANY     /rest/tx/*               -> rest_tx            (prefix, from the uri_prefixes table; REST handlers never check the method)
//   ANY     /rest/block/*            -> rest_block
//   ANY     /rest/chaininfo*         -> rest_chaininfo     (prefix without a trailing slash, so it also matches ".json")
//   ANY     *                        -> 404 from http_request_cb when no prefix matches
// ANY here = GET|POST|HEAD|PUT: libevent's default mask also lets DELETE through, and the wrapper rejects it as UNKNOWN with 405.

#include <event2/event.h>
#include <event2/http.h>
#include <event2/buffer.h>

#include <functional>
#include <string>
#include <vector>

class HTTPRequest {
public:
    enum RequestMethod { UNKNOWN, GET, POST, HEAD, PUT };

    explicit HTTPRequest(struct evhttp_request *req) : m_req(req) {}

    std::string GetURI() const { return evhttp_request_get_uri(m_req); }

    RequestMethod GetRequestMethod() const
    {
        switch (evhttp_request_get_command(m_req)) {
        case EVHTTP_REQ_GET: return GET;
        case EVHTTP_REQ_POST: return POST;
        case EVHTTP_REQ_HEAD: return HEAD;
        case EVHTTP_REQ_PUT: return PUT;
        default: return UNKNOWN;
        }
    }

    void WriteReply(int status, const std::string &body = "")
    {
        evbuffer_add(evhttp_request_get_output_buffer(m_req), body.data(), body.size());
        evhttp_send_reply(m_req, status, nullptr, nullptr);
    }

private:
    struct evhttp_request *m_req;
};

using HTTPRequestHandler = std::function<bool(HTTPRequest *req, const std::string &)>;

struct HTTPPathHandler {
    std::string prefix;
    bool exactMatch;
    HTTPRequestHandler handler;
};

static std::vector<HTTPPathHandler> pathHandlers;

void RegisterHTTPHandler(const std::string &prefix, bool exactMatch, const HTTPRequestHandler &handler)
{
    pathHandlers.push_back({prefix, exactMatch, handler});
}

static void http_request_cb(struct evhttp_request *req, void *)
{
    HTTPRequest hreq(req);
    if (hreq.GetRequestMethod() == HTTPRequest::UNKNOWN) {
        hreq.WriteReply(HTTP_BADMETHOD);
        return;
    }
    std::string strURI = hreq.GetURI();
    for (const HTTPPathHandler &entry : pathHandlers) {
        bool match = entry.exactMatch ? (strURI == entry.prefix) : strURI.starts_with(entry.prefix);
        if (match) {
            entry.handler(&hreq, strURI.substr(entry.prefix.size()));
            return;
        }
    }
    hreq.WriteReply(HTTP_NOTFOUND);
}

bool InitHTTPServer(struct event_base *base, struct evhttp *&http)
{
    http = evhttp_new(base);
    evhttp_set_gencb(http, http_request_cb, nullptr);
    return evhttp_bind_socket(http, "127.0.0.1", 8332) == 0;
}

// ---- httprpc.cpp-shaped caller ----
static bool HTTPReq_JSONRPC(HTTPRequest *req)
{
    if (req->GetRequestMethod() != HTTPRequest::POST) {
        req->WriteReply(HTTP_BADMETHOD, "JSONRPC server handles only POST requests");
        return false;
    }
    req->WriteReply(HTTP_OK, "{}");
    return true;
}

void StartHTTPRPC(bool wallet_enabled)
{
    auto handle_rpc = [](HTTPRequest *req, const std::string &) { return HTTPReq_JSONRPC(req); };
    RegisterHTTPHandler("/", true, handle_rpc);
    if (wallet_enabled) {
        RegisterHTTPHandler("/wallet/", false, handle_rpc);
    }
}

// ---- rest.cpp-shaped caller: a table of {prefix, handler} pairs registered in a loop ----
static bool rest_tx(HTTPRequest *req, const std::string &strURIPart)
{
    req->WriteReply(HTTP_OK, strURIPart);
    return true;
}

static bool rest_block(HTTPRequest *req, const std::string &strURIPart)
{
    req->WriteReply(HTTP_OK, strURIPart);
    return true;
}

static bool rest_chaininfo(HTTPRequest *req, const std::string &)
{
    req->WriteReply(HTTP_OK, "{}");
    return true;
}

static const struct {
    const char *prefix;
    bool (*handler)(HTTPRequest *req, const std::string &strURIPart);
} uri_prefixes[] = {
    {"/rest/tx/", rest_tx},
    {"/rest/block/", rest_block},
    {"/rest/chaininfo", rest_chaininfo},
};

void StartREST()
{
    for (const auto &up : uri_prefixes) {
        RegisterHTTPHandler(up.prefix, false, up.handler);
    }
}
