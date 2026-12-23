#!/usr/bin/env python3
"""Mock for the Axis2 console of BridgeHead FileStore (CVE-2026-39920). Page texts copy Apache Axis2 1.6.2.

FS_MODE: vuln, patched (default password refused), vuln_redirect (Axis2 1.8 flow: relative redirects),
anyone (welcome page for any password), anyone_redirect (redirects any password to the welcome page), axis2 (default credentials, but not under a FileStore path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FS_MODE", "patched")
CTX = "/axis2" if MODE == "axis2" else "/FileStoreWebService"
SESSION = "NOCTISFILESTORESESSION0123456789"

ADMIN = (
    "<html><head><title>Axis2 :: Administration Page</title></head><body>"
    "<h1>Welcome to Axis2 Web Admin Module !!</h1>"
    "<p>You are now logged into the Axis2 administration console from inside</p></body></html>"
)
LOGIN = (
    "<html><head><title>Login to Axis2 :: Administration page</title></head><body>"
    "<form name=\"LoginForm\" method=\"post\" action=\"axis2-admin/login\"></form>"
    "<font color=\"red\">&nbsp;Invalid auth credentials!&nbsp;</font></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=ISO-8859-1")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != CTX + "/axis2-admin/login":
            return self._send(404, "Not Found")
        good = form.get("userName") == ["admin"] and form.get("password") == ["axis2"] and MODE != "patched"
        cookie = [("Set-Cookie", "JSESSIONID=%s; Path=%s" % (SESSION if good else "other", CTX))]
        if MODE == "anyone":
            return self._send(200, ADMIN, cookie)
        if MODE == "vuln_redirect":
            target = "index;jsessionid=" + SESSION if good else "welcome?failed=true"
            return self._send(302, "", cookie + [("Location", target)])
        if MODE == "anyone_redirect":
            return self._send(302, "", cookie + [("Location", "index;jsessionid=" + SESSION)])
        return self._send(200, ADMIN if good else LOGIN, cookie)

    def do_GET(self):
        if self.path.startswith(CTX + "/axis2-admin/index;jsessionid="):
            return self._send(200, ADMIN)
        if self.path.startswith(CTX + "/axis2-admin/"):
            return self._send(200, LOGIN)
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
