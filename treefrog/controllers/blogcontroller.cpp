// TreeFrog Framework v2.12.1 - controllers/blogcontroller.cpp
//
// Registration: T_DEFINE_CONTROLLER(X) at the bottom of the .cpp inserts a factory under the key
// lowercase("X") into Tf::objectFactories(). The dispatcher looks up "<segment>controller", so only
// registered classes whose name ends in "Controller" are reachable over HTTP.
//
// Expected endpoints (same as blogcontroller.h; repeated because the HTTP method is only visible here):
//   ANY       /blog, /blog/index           -> BlogController::index()
//   ANY       /blog/show/:param            -> BlogController::show(QString)
//   GET|POST  /blog/create                 -> BlogController::create()          (switch on request().method())
//   GET|POST  /blog/save/:param            -> BlogController::save(QString)     (switch on request().method())
//   POST      /blog/remove/:param          -> BlogController::remove(QString)   (if on httpRequest().method())
//   ANY       /blog/archive/:param/:param  -> BlogController::archive(QString,QString)
//   ANY       /blog/tagged/:param[/:param] -> BlogController::tagged(...)
//   ANY       /blog/purgeCache             -> BlogController::purgeCache()
//   ANY       /apibook, /apibook/index     -> ApiBookController::index()
//   ANY       /apibook/get/:param          -> ApiBookController::get(QString)
//   POST      /apibook/create              -> ApiBookController::create()
//   POST|PUT  /apibook/save/:param         -> ApiBookController::save(QString)
//   POST|DELETE /apibook/remove/:param     -> ApiBookController::remove(QString)
//   (DraftController is NOT registered -> /draft returns 404 / falls back to public/ static lookup)
#include "blogcontroller.h"
#include "blogservice.h"
#include <TreeFrogController>
#include <QJsonArray>
#include <QJsonObject>

static BlogService service;


bool BlogController::preFilter()
{
    return ApplicationController::preFilter();
}


QVariantMap BlogController::loadPost(const QString &id)
{
    return service.find(id.toInt());
}


void BlogController::index()
{
    auto postList = service.all();
    texport(postList);
    render();
}


void BlogController::show(const QString &id)
{
    auto post = loadPost(id);
    texport(post);
    render();
}


void BlogController::create()
{
    switch (request().method()) {
    case Tf::Get:
        render();
        break;

    case Tf::Post: {
        int id = service.create(request());
        if (id > 0) {
            redirect(urla("show", id));
        } else {
            render();
        }
        break;
    }

    default:
        renderErrorResponse(Tf::NotFound);
        break;
    }
}


void BlogController::save(const QString &id)
{
    switch (request().method()) {
    case Tf::Get: {
        auto post = loadPost(id);
        texport(post);
        render();
        break;
    }

    case Tf::Post:
        if (service.save(request(), id.toInt()) > 0) {
            redirect(urla("show", id));
        } else {
            redirect(urla("save", id));
        }
        break;

    default:
        renderErrorResponse(Tf::NotFound);
        break;
    }
}


void BlogController::remove(const QString &id)
{
    if (httpRequest().method() != Tf::Post) {
        renderErrorResponse(Tf::NotFound);
        return;
    }
    service.remove(id.toInt());
    redirect(url("Blog", "index"));
}


void BlogController::archive(const QString &year, const QString &month)
{
    auto postList = service.archive(year.toInt(), month.toInt());
    texport(postList);
    render("index");
}


void BlogController::tagged(const QString &tag)
{
    renderJson(QStringList {tag});
}


void BlogController::tagged(const QString &tag1, const QString &tag2)
{
    renderJson(QStringList {tag1, tag2});
}


void BlogController::purgeCache()
{
    service.purgeCache();
    renderText("purged");
}


void ApiBookController::index()
{
    renderJson(service.allBooksJson());
}


void ApiBookController::get(const QString &id)
{
    renderJson(service.bookJson(id.toInt()));
}


void ApiBookController::create()
{
    QJsonObject json;
    if (request().method() == Tf::Post) {
        json = service.createBook(request().jsonData().object());
        setStatusCode(Tf::Created);
    } else {
        setStatusCode(Tf::BadRequest);
    }
    renderJson(json);
}


void ApiBookController::save(const QString &id)
{
    QJsonObject json;
    switch (request().method()) {
    case Tf::Post:
    case Tf::Put:
        json = service.saveBook(id.toInt(), request().jsonData().object());
        break;
    default:
        setStatusCode(Tf::BadRequest);
        break;
    }
    renderJson(json);
}


void ApiBookController::remove(const QString &id)
{
    switch (request().method()) {
    case Tf::Post:
    case Tf::Delete:
        service.removeBook(id.toInt());
        renderJson(QJsonObject {{"removed", id}});
        break;
    default:
        setStatusCode(Tf::BadRequest);
        renderJson(QJsonObject {});
        break;
    }
}


void DraftController::index()
{
    render();
}


// Don't remove below this line
T_DEFINE_CONTROLLER(BlogController)
T_DEFINE_CONTROLLER(ApiBookController)
