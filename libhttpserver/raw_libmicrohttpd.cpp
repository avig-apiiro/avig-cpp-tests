// GNU libmicrohttpd 1.0.x (C API, used here from C++). There is NO routing table: the daemon has exactly one
// access-handler callback (MHD_AccessHandlerCallback) passed to MHD_start_daemon, and every "route" is a
// hand-written comparison of the `url` / `method` C strings inside that callback (or helpers it calls).
//
// Expected endpoints (only recoverable heuristically, from strcmp/== comparisons in the access handler):
//   GET   /                 -> answer_to_connection (inline branch)
//   GET   /api/status       -> handle_status
//   POST  /api/upload       -> handle_upload
//   ANY   /files/*          -> handle_files (strncmp prefix test)
//   (anything else -> 404 in answer_to_connection)
//   no WebSocket routes here (libmicrohttpd's separate microhttpd_ws / MHD_upgrade API is not used)

#include <cstdio>
#include <cstring>
#include <string>

#include <microhttpd.h>

static MHD_Result send_text(MHD_Connection* connection, unsigned int status, const std::string& body) {
    MHD_Response* response = MHD_create_response_from_buffer(body.size(), (void*) body.data(), MHD_RESPMEM_MUST_COPY);
    MHD_Result ret = MHD_queue_response(connection, status, response);
    MHD_destroy_response(response);
    return ret;
}

static MHD_Result handle_status(MHD_Connection* connection) {
    return send_text(connection, MHD_HTTP_OK, "{\"status\":\"up\"}");
}

static MHD_Result handle_upload(MHD_Connection* connection, const char* upload_data, size_t* upload_data_size) {
    if (*upload_data_size != 0) {
        *upload_data_size = 0;
        return MHD_YES;
    }
    return send_text(connection, MHD_HTTP_CREATED, "stored");
}

static MHD_Result handle_files(MHD_Connection* connection, const char* url) {
    return send_text(connection, MHD_HTTP_OK, std::string("file: ") + url);
}

static MHD_Result answer_to_connection(void* cls, MHD_Connection* connection, const char* url, const char* method,
                                       const char* version, const char* upload_data, size_t* upload_data_size,
                                       void** req_cls) {
    if (*req_cls == nullptr) {
        static int first_call_marker;
        *req_cls = &first_call_marker;
        return MHD_YES;
    }

    const std::string path(url);

    if (0 == strcmp(method, MHD_HTTP_METHOD_GET) && path == "/") {
        return send_text(connection, MHD_HTTP_OK, "index");
    }
    if (0 == strcmp(method, "GET") && 0 == strcmp(url, "/api/status")) {
        return handle_status(connection);
    }
    if (0 == strcmp(method, MHD_HTTP_METHOD_POST) && path == "/api/upload") {
        return handle_upload(connection, upload_data, upload_data_size);
    }
    if (0 == strncmp(url, "/files/", 7)) {
        return handle_files(connection, url);
    }
    return send_text(connection, MHD_HTTP_NOT_FOUND, "not found");
}

int main() {
    MHD_Daemon* daemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD, 8080, nullptr, nullptr,
                                          &answer_to_connection, nullptr, MHD_OPTION_END);
    if (daemon == nullptr) {
        return 1;
    }
    (void) getchar();
    MHD_stop_daemon(daemon);
    return 0;
}
