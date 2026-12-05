#!/usr/bin/env python3
"""Novell GroupWise 2014 Administration console mock (CVE-2014-0600).

vuln    (< 2014 SP1): FileUploadServlet answers an anonymous multipart POST carrying
                      poLibMaintenanceFileSave with the GWCheck options download
                      (Content-Disposition: attachment; filename="gwcheck.opt").
patched (2014 SP1):   the servlet needs a console session — anonymous requests are
                      redirected to /gwadmin-console/login.jsp.
blanket:              a catch-all page that names gwcheck.opt / x-download in its BODY
                      (no attachment header) — must not be reported.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GROUPWISE_MODE", "patched")
UPLOAD = "/gwadmin-console/gwAdminConsole/fileUpload"
LOGIN = "/gwadmin-console/login.jsp"

LOGIN_PAGE = (
    "<html><head><title>GroupWise Administration Console</title></head><body>"
    "<form method=\"post\" action=\"/gwadmin-console/j_security_check\">"
    "<input name=\"j_username\"/><input type=\"password\" name=\"j_password\"/>"
    "</form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket":
            self._send(200, "<html><body>Download gwcheck.opt (application/x-download): "
                            "filename=\"gwcheck.opt\"</body></html>")
        elif path == LOGIN:
            self._send(200, LOGIN_PAGE)
        elif path.startswith("/gwadmin-console"):
            self._send(302, "", extra={"Location": LOGIN})
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._read_body()
        if MODE == "blanket":
            return self.do_GET()
        if path != UPLOAD:
            return self.do_GET()
        if MODE != "vuln":
            # SP1: FileUploadServlet sits behind the console login.
            self._send(302, "", extra={"Location": LOGIN})
            return
        m = re.search(rb'name="poLibMaintenanceFileSave"\r\n\r\n(.*?)\r\n--', body, re.S)
        if not m:
            self._send(200, "", ct="text/plain")
            return
        self._send(200, m.group(1), ct="application/x-download",
                   extra={"Content-Disposition": 'attachment; filename="gwcheck.opt"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
