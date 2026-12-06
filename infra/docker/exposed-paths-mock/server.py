#!/usr/bin/env python3
"""Exposed sensitive files / debug endpoints — target for general/exposed-paths.

EXPOSED_MODE:
  vuln      serves the real-looking content of every probed path
            (.git/config, .env, .htaccess, phpinfo, server-status, Tomcat
            manager, actuator/env, pprof, swagger/openapi); 404 elsewhere.
  patched   an ordinary site: the sensitive paths are 403/404, while /admin,
            /admin/, /wp-admin/, /console and /debug answer 200 with a login
            page and /actuator/health with {"status":"UP"} — none of which
            is an exposure.
  echo      every request answers 200 and echoes the raw request (line,
            headers, body, URL-decoded copy) — echo/debug pages, WAF pages.
  catchall  every path answers 200 with the SAME body holding all the
            sensitive contents (tarpit / soft-404) — the random-path control
            must suppress every finding.
  title     soft-404: every path answers 200 with the request path in the
            <title> ("<title>/debug/pprof/</title>") — a pattern built from
            the path itself would match.
"""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EXPOSED_MODE", "patched")

FILES = {
    "/.git/config": (
        "text/plain",
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
        "\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = git@example.internal:app/site.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n",
    ),
    "/.env": (
        "text/plain",
        "APP_NAME=Site\nAPP_ENV=production\nAPP_KEY=base64:bm9jdGlzLW1vY2sta2V5LW5vdC1yZWFsLXZhbHVlcw==\n"
        "DB_CONNECTION=mysql\nDB_HOST=10.0.0.5\nDB_DATABASE=site\nDB_USERNAME=site\nDB_PASSWORD=mock-not-a-secret\n",
    ),
    "/.htaccess": (
        "text/plain",
        "Options -Indexes\nRewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\n"
        "RewriteRule ^ index.php [L]\nAuthType Basic\nAuthUserFile /var/www/.htpasswd\n",
    ),
    "/phpinfo.php": (
        "text/html",
        "<!DOCTYPE html><html><head><title>PHP 8.2.12 - phpinfo()</title></head><body>"
        "<div class=\"center\"><table><tr class=\"h\"><td><h1 class=\"p\">PHP Version 8.2.12</h1></td></tr></table>"
        "<table><tr><td class=\"e\">System </td><td class=\"v\">Linux web 6.1.0 x86_64 </td></tr></table>"
        "<table><tr class=\"v\"><td>This program makes use of the Zend Scripting Language Engine:<br />"
        "Zend Scripting Language Engine:<br />Zend&nbsp;Engine&nbsp;v4.2.12, Copyright (c) Zend Technologies</td></tr></table></div></body></html>",
    ),
    "/server-status": (
        "text/html",
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\"><html><head><title>Apache Status</title></head><body>"
        "<h1>Apache Server Status for 127.0.0.1 (via 127.0.0.1)</h1><dl><dt>Server Version: Apache/2.4.57 (Debian)</dt>"
        "<dt>Server MPM: event</dt></dl><dl><dt>Server uptime:  3 hours 2 minutes</dt></dl></body></html>",
    ),
    "/manager/html": (
        "text/html",
        "<html><head><title>/manager</title></head><body><table><tr><td class=\"title\">Tomcat Web Application Manager</td></tr></table>"
        "<table><tr><td><a href=\"/examples/\">/examples</a></td>"
        "<td><form method=\"post\" action=\"/manager/html/stop?path=/examples\"></form>"
        "<form method=\"post\" action=\"/manager/html/reload?path=/examples\"></form>"
        "<form method=\"post\" action=\"/manager/html/undeploy?path=/examples\"></form></td></tr></table></body></html>",
    ),
    "/actuator/env": (
        "application/vnd.spring-boot.actuator.v3+json",
        '{"activeProfiles":["prod"],"propertySources":[{"name":"server.ports","properties":'
        '{"local.server.port":{"value":8080}}},{"name":"systemEnvironment","properties":'
        '{"JAVA_HOME":{"value":"/opt/java/openjdk"},"DB_PASSWORD":{"value":"******"}}}]}',
    ),
    "/debug/pprof/": (
        "text/html",
        "<html><head><title>/debug/pprof/</title></head><body>/debug/pprof/<br><p>Set debug=1 as a query "
        "parameter to export in legacy text format</p><br>Types of profiles available:<table>"
        "<tr><td>12</td><td><a href='goroutine?debug=1'>goroutine</a></td></tr></table></body></html>",
    ),
    "/api/swagger.json": (
        "application/json",
        '{"swagger":"2.0","info":{"title":"Internal API","version":"1.4"},"basePath":"/api",'
        '"paths":{"/users":{"get":{"summary":"List users"}}}}',
    ),
    "/api/openapi.json": (
        "application/json",
        '{"openapi":"3.0.3","info":{"title":"Internal API","version":"1.4"},'
        '"paths":{"/users":{"get":{"summary":"List users"}}}}',
    ),
}

LOGIN = (
    "<html><head><title>Sign in</title></head><body><form method=\"post\" action=\"/login\">"
    "<input name=\"user\"><input name=\"password\" type=\"password\"><button>Sign in</button></form></body></html>"
)
PATCHED_200 = {
    "/admin": ("text/html", LOGIN),
    "/admin/": ("text/html", LOGIN),
    "/wp-admin/": ("text/html", LOGIN),
    "/console": ("text/html", LOGIN),
    "/debug": ("text/html", "<html><body>Debug mode is disabled.</body></html>"),
    "/actuator/health": ("application/json", '{"status":"UP"}'),
}

CATCHALL_BODY = "\n".join(body for _, body in FILES.values())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        req_body = self.rfile.read(n) if n else b""
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            raw = (self.requestline + "\r\n" + str(self.headers) + "\r\n").encode("latin-1", "replace") + req_body
            txt = raw.decode("latin-1")
            self._send(200, "<html><body><pre>" + txt + "</pre>\n" + urllib.parse.unquote_plus(txt) + "</body></html>", "text/html")
        elif MODE == "title":
            self._send(200, "<html><head><title>" + path + "</title></head><body>Page not found</body></html>", "text/html")
        elif MODE == "catchall":
            self._send(200, CATCHALL_BODY, "text/html")
        elif MODE == "vuln" and path in FILES:
            ct, body = FILES[path]
            self._send(200, body, ct)
        elif MODE == "patched" and path in PATCHED_200:
            ct, body = PATCHED_200[path]
            self._send(200, body, ct)
        elif MODE == "patched" and path in FILES:
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>", "text/html")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    do_GET = _any
    do_POST = _any
    do_HEAD = _any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
