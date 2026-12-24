// CppCMS 2.0.3 service configuration (JSON with comments, passed as: ./shop -c config.js)
//
// Affects final routes ONLY through SCRIPT_NAME (built-in "http" API):
//   http.script_names (+ http.script, appended last) are literal prefixes stripped from the request path;
//   the stripped part becomes SCRIPT_NAME, the remainder becomes PATH_INFO, and cppcms::application
//   dispatchers match PATH_INFO. With api "fastcgi"/"scgi", SCRIPT_NAME comes from the web server instead.
//
// Static file mount (marked STATIC): file_server is mounted by the service itself with mount_point("")
// so it gets requests whose SCRIPT_NAME is empty (= paths not under any script name):
//   STATIC GET /*        -> ./www          (document_root)
//   STATIC GET /media/*  -> ./media        (alias)
{
	"service" : {
		"api" : "http",
		"port" : 8080,
		"ip" : "0.0.0.0"
	},
	"http" : {
		"script_names" : [ "/shop", "/rpc", "/feed" ],
		"script" : "/admin"
	},
	"file_server" : {
		"enable" : true,
		"document_root" : "./www",
		"alias" : [
			{ "url" : "/media", "path" : "./media" }
		]
	},
	"shop" : {
		"root" : "/shop"
	}
}
