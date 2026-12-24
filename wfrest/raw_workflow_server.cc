// sogou/workflow v1.1.1, raw WFHttpServer (no wfrest). Workflow has NO HTTP routing table: a server takes exactly ONE
// process callback `void(WFHttpTask *)` for every request; any "routing" is hand-written comparisons on
// req->get_method() / req->get_request_uri() inside that callback (or a user-built std::map dispatch).
//
// Expected endpoints: none from a framework routing API. Only heuristic, hand-written dispatch exists:
//   (implicit) ALL methods, ALL paths  -> process                        (the single server callback)
//   GET     /ping                       -> process (strcmp branch)        heuristic only
//   POST    /api/items                  -> handle_items (strcmp branch)   heuristic only
//   *       /files/<anything>           -> serve_file (strncmp prefix)    heuristic only, [STATIC]-like
//   GET     /metrics                    -> lambda via user-built std::map  heuristic only
//   (implicit) ALL methods, ALL paths on port 8443 -> admin_process (second server, bound with std::bind)

#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <csignal>

#include "workflow/HttpMessage.h"
#include "workflow/HttpUtil.h"
#include "workflow/WFServer.h"
#include "workflow/WFHttpServer.h"
#include "workflow/WFTaskFactory.h"
#include "workflow/WFFacilities.h"

using namespace protocol;

static WFFacilities::WaitGroup wait_group(1);

static void handle_items(WFHttpTask *task)
{
    task->get_resp()->append_output_body("created");
    task->get_resp()->set_status_code("201");
}

static void serve_file(WFHttpTask *task, const std::string &path)
{
    task->get_resp()->append_output_body("file " + path);
}

static const std::map<std::string, std::function<void(WFHttpTask *)>> get_table = {
    {"/metrics", [](WFHttpTask *task) { task->get_resp()->append_output_body("up 1"); }},
};

static void process(WFHttpTask *task)
{
    HttpRequest *req = task->get_req();
    HttpResponse *resp = task->get_resp();
    const char *method = req->get_method();
    std::string uri = req->get_request_uri();
    std::string path = uri.substr(0, uri.find('?'));

    resp->set_http_version("HTTP/1.1");
    resp->set_status_code("200");
    resp->add_header_pair("Content-Type", "text/plain");

    if (strcmp(method, "GET") == 0 && path == "/ping")
    {
        resp->append_output_body("pong");
    }
    else if (strcmp(method, HttpMethodPost) == 0 && strcmp(path.c_str(), "/api/items") == 0)
    {
        handle_items(task);
    }
    else if (strncmp(path.c_str(), "/files/", 7) == 0)
    {
        serve_file(task, path.substr(7));
    }
    else if (strcmp(method, "GET") == 0 && get_table.count(path))
    {
        get_table.at(path)(task);
    }
    else
    {
        resp->set_status_code("404");
    }
}

static void admin_process(WFHttpTask *task, const char *token)
{
    task->get_resp()->append_output_body(token);
}

static void sig_handler(int)
{
    wait_group.done();
}

int main()
{
    signal(SIGINT, sig_handler);

    WFHttpServer server(process);

    struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
    params.max_connections = 4096;
    WFServer<HttpRequest, HttpResponse> admin(&params,
        std::bind(admin_process, std::placeholders::_1, "secret-free-placeholder"));

    if (server.start(8080) == 0 && admin.start(8443, "server.crt", "server.key") == 0)
    {
        wait_group.wait();
        admin.stop();
        server.stop();
    }
    return 0;
}
