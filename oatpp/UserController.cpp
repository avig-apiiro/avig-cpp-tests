/*
 * oat++ 1.3.0 - out-of-line bodies for endpoints declared in UserController.hpp.
 *
 * Expected endpoints defined (route + method are in the header; only the implementation is here):
 *   GET /api/v1/users/{userId}/avatar -> UserController::getAvatar   (route from ENDPOINT(...) declaration in UserController.hpp)
 *
 * Nothing in this file names a route or an HTTP method. A single-file pass can't tell that getAvatar is an
 * endpoint. It has to join `ENDPOINT("GET", "/users/{userId}/avatar", getAvatar, ...);` in the header with
 * `UserController::getAvatar` here by class name + method name.
 */

#include "UserController.hpp"

std::shared_ptr<oatpp::web::protocol::http::outgoing::Response>
UserController::getAvatar(const oatpp::Int64& userId) {
  auto png = oatpp::String::loadFromFile("/var/lib/app/avatars/default.png");
  OATPP_ASSERT_HTTP(png, Status::CODE_404, "Avatar not found");
  auto response = createResponse(Status::CODE_200, png);
  response->putHeader(Header::CONTENT_TYPE, "image/png");
  return response;
}

oatpp::List<oatpp::Object<UserDto>> UserController::listUsers(v_int32 offset, v_int32 limit) {
  auto result = oatpp::List<oatpp::Object<UserDto>>::createShared();
  for (v_int32 i = offset; i < offset + limit; i++) {
    auto dto = UserDto::createShared();
    dto->id = i;
    result->push_back(dto);
  }
  return result;
}
