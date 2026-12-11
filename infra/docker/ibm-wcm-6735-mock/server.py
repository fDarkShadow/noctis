#!/usr/bin/env python3
# Mock for CVE-2013-6735 — IBM Web Content Manager (WebSphere Portal) XPath
# injection in the /wps/wcm/connect/<library> path.
#
# A library name is placed in an XPath predicate. An always-false injection
# ('x' or 'a'='b) finds no library -> 404; an always-true one ('x' or 'a'='a)
# matches the protected library -> 302 to the WCM login page.
#
# WCM_MODE
#   vuln    : injected predicate is evaluated (404 for false, 302 login for true).
#   patched : input is escaped — every injected name is "not found" (404).
#   login   : every /wps/wcm/connect/ URL redirects to the login page (a portal
#             that sends everything to login — must not be reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WCM_MODE", "patched")
LOGIN = "/wps/wcm/webinterface/login/login.jsp"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = urlsplit(self.path).path
        path = unquote(raw)
        pre = "/wps/wcm/connect/"
        if not path.startswith(pre):
            return self._send(404, "<h1>404</h1>")
        name = path[len(pre):]
        if MODE == "login":
            return self._send(302, "", {"Location": LOGIN})
        if MODE == "vuln" and name.startswith("'") and " or " in name:
            truth = name.rsplit(" or ", 1)[1]  # 'a'='a   /   'a'='b
            parts = truth.strip("'").split("'='")
            if len(parts) == 2 and parts[0] == parts[1]:
                return self._send(302, "", {"Location": LOGIN})
        self._send(404, "<h1>404 Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
