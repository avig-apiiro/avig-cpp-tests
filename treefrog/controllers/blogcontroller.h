// TreeFrog Framework v2.12.1 - controllers/blogcontroller.h
//
// Convention-based routing (always active, in addition to config/routes.cfg):
//   /<lowercased class name minus "Controller">/<slot name>/<arg1>/<arg2>/...   (any HTTP method)
//   missing action segment -> "index". Controller segment is case-insensitive, action segment is case-sensitive.
//   Args are passed positionally as QString; the slot overload with the matching arg count is chosen.
//
// Expected endpoints (ANY = every HTTP method reaches the slot; method checks happen inside the body):
//   ANY  /blog                          -> BlogController::index()            (default action)
//   ANY  /blog/index                    -> BlogController::index()
//   ANY  /blog/show/:param              -> BlogController::show(QString)
//   ANY  /blog/create                   -> BlogController::create()           (body handles GET, POST)
//   ANY  /blog/save/:param              -> BlogController::save(QString)      (body handles GET, POST)
//   ANY  /blog/remove/:param            -> BlogController::remove(QString)    (body handles POST only)
//   ANY  /blog/archive/:param/:param    -> BlogController::archive(QString,QString)
//   ANY  /blog/tagged/:param            -> BlogController::tagged(QString)
//   ANY  /blog/tagged/:param/:param     -> BlogController::tagged(QString,QString)
//   ANY  /blog/purgeCache               -> BlogController::purgeCache()       (private slot - still dispatchable)
//   ANY  /apibook                       -> ApiBookController::index()         (default action)
//   ANY  /apibook/index                 -> ApiBookController::index()
//   ANY  /apibook/get/:param            -> ApiBookController::get(QString)
//   ANY  /apibook/create                -> ApiBookController::create()        (body handles POST)
//   ANY  /apibook/save/:param           -> ApiBookController::save(QString)   (body handles POST, PUT)
//   ANY  /apibook/remove/:param         -> ApiBookController::remove(QString) (body handles POST, DELETE)
// Not endpoints: BlogController::preFilter (virtual, not a slot), BlogController::loadPost (protected, not a slot),
//   ApplicationController (disabled name "application"), DraftController (no T_DEFINE_CONTROLLER anywhere).
// Routes from config/routes.cfg additionally map /posts..., /archive..., /tags..., /api/v1/books... to these slots.
#pragma once
#include "applicationcontroller.h"
#include <TActionController>


class T_CONTROLLER_EXPORT BlogController : public ApplicationController {
    Q_OBJECT
public:
    BlogController() : ApplicationController() { }

public slots:
    void index();
    void show(const QString &id);
    void create();
    void save(const QString &id);
    void remove(const QString &id);
    void archive(const QString &year, const QString &month);
    void tagged(const QString &tag);
    void tagged(const QString &tag1, const QString &tag2);

protected:
    bool preFilter() override;
    QVariantMap loadPost(const QString &id);

private slots:
    void purgeCache();
};


class T_CONTROLLER_EXPORT ApiBookController : public ApplicationController {
    Q_OBJECT
public Q_SLOTS:
    void index();
    void get(const QString &id);
    void create();
    void save(const QString &id);
    void remove(const QString &id);
};


class T_CONTROLLER_EXPORT DraftController : public ApplicationController {
    Q_OBJECT
public slots:
    void index();
};
