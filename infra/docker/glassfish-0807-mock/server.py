#!/usr/bin/env python3
"""Oracle GlassFish administration console mock for CVE-2011-0807.

The real console (port 4848) protects its JSF pages with a servlet security
constraint listing the upper-case verbs only. On GlassFish 2.1 / 2.1.1 / 3.0.1
and Sun Java System Application Server 9.1, a request sent with a lower-case
verb ("get") escapes the constraint and the JSF servlet still renders the
page, so the protected deployment form is returned without a login.

GLASSFISH_VERSION selects the console layout:
  3 (default) — /common/applications/uploadFrame.jsf,
                <title>Deploy Applications or Modules</title>
  2           — /applications/upload.jsf,
                <title>Deploy Enterprise Applications/Modules</title>

GLASSFISH_MODE:
  vuln    — lower-case "get" on the deployment page returns it (200); the
            normal "GET" gets the login page.
  patched — GlassFish 3.1+: every verb gets the login page.
GLASSFISH_ADMIN_OPEN=1 models a console with an empty admin password: the
deployment page is returned to every verb (no login asked at all).
GLASSFISH_LAZY=1 models the 3.0.x lazy console install: the first request
starts the "install", and for LAZY_SECONDS every request gets the
"Admin Console is loading" page (meta refresh after 5 s), as the real
AdminConsoleAdapter does.

CVE-2011-1511 (same console, TRACE verb not covered by the constraint):
  vuln mode — `TRACE /common/logViewer/logViewer.jsf` returns the Log Viewer
  page (200); GET gets the login page. patched mode — TRACE answers
  "405 TRACE method is not allowed". GLASSFISH_ADMIN_OPEN=1 serves the Log
  Viewer to GET as well (no login at all).

Nothing is ever deployed: the pages are constant strings.
"""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GLASSFISH_MODE", "patched") == "vuln"
MAJOR = os.environ.get("GLASSFISH_VERSION", "3")
ADMIN_OPEN = os.environ.get("GLASSFISH_ADMIN_OPEN", "0") == "1"
LAZY = os.environ.get("GLASSFISH_LAZY", "0") == "1"
LAZY_SECONDS = 5
_load_started = None

if MAJOR == "2":
    DEPLOY_PATH = "/applications/upload.jsf"
    DEPLOY_TITLE = "Deploy Enterprise Applications/Modules"
    SERVER = "Sun GlassFish Enterprise Server v2.1.1"
else:
    DEPLOY_PATH = "/common/applications/uploadFrame.jsf"
    DEPLOY_TITLE = "Deploy Applications or Modules"
    SERVER = "GlassFish Server Open Source Edition 3.0.1"

DEPLOY_PAGE = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
    "<html><head><title>" + DEPLOY_TITLE + "</title></head>\n"
    "<body><form id=\"form\" method=\"post\" enctype=\"multipart/form-data\">\n"
    "<span>Packaged File to Be Uploaded to the Server</span>\n"
    "<input type=\"file\" name=\"form:sheet1:section1:prop1:fileupload\">\n"
    "<input type=\"submit\" value=\"  OK  \"></form></body></html>\n"
)

LOGIN_PAGE = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
    "<html><head><title>Login</title></head>\n"
    "<body><h1>" + SERVER + " Administration Console</h1>\n"
    "<form method=\"POST\" action=\"j_security_check\">"
    "<input name=\"j_username\"><input name=\"j_password\" type=\"password\">"
    "</form></body></html>\n"
)

LOADING_PAGE = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" "
    "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n"
    "<head>\n<title>Admin Console</title>\n"
    "<meta http-equiv=\"refresh\" content=\"5;url=\" />\n</head>\n"
    "<body><h1>Admin Console is loading...</h1></body></html>\n"
)

LOGVIEWER_PATH = "/common/logViewer/logViewer.jsf"
LOGVIEWER_PAGE = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
    "<html><head><title>Log Viewer</title></head>\n"
    "<body><h1>Log Viewer</h1></body></html>\n"
)

NOT_FOUND = "<html><body><h1>HTTP Status 404 - Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "Servlet/3.0, JSF/1.2")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _route(self, constrained):
        """constrained=True when the verb is one the security constraint lists."""
        global _load_started
        if LAZY:
            now = time.monotonic()
            if _load_started is None:
                _load_started = now
            if now - _load_started < LAZY_SECONDS:
                self._send(200, LOADING_PAGE)
                return
        raw = self.path.split("?", 1)[0]
        if raw == LOGVIEWER_PATH:
            self._send(200, LOGVIEWER_PAGE if ADMIN_OPEN else LOGIN_PAGE)
        elif raw == DEPLOY_PATH:
            if ADMIN_OPEN or (VULN_MODE and not constrained):
                self._send(200, DEPLOY_PAGE)
            else:
                # Form authentication: the login page is served in place.
                self._send(200, LOGIN_PAGE)
        elif raw in ("/", "/login.jsf", "/common/index.jsf", "/index.jsf"):
            self._send(200, DEPLOY_PAGE if ADMIN_OPEN else LOGIN_PAGE)
        else:
            self._send(404, NOT_FOUND)

    def do_GET(self):
        self._route(constrained=True)

    def do_POST(self):
        self._route(constrained=True)

    def do_HEAD(self):
        self._route(constrained=True)

    def do_TRACE(self):
        # CVE-2011-1511: TRACE is not in the security constraint's verb list.
        if self.path.split("?", 1)[0] == LOGVIEWER_PATH:
            if VULN_MODE or ADMIN_OPEN:
                self._send(200, LOGVIEWER_PAGE)
            else:
                self._send(405, "<html><body>405 TRACE method is not allowed</body></html>")
        else:
            self._send(404, NOT_FOUND)

    # Lower-case verbs: http.server dispatches "get" to do_get. They are not
    # listed in the console's security constraint.
    def do_get(self):
        self._route(constrained=False)

    def do_post(self):
        self._route(constrained=False)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
