#!/usr/bin/env python3
# Mock for Spring Data Commons SpEL injection (CVE-2018-1273).
#
# Models the vulhub spring-data-commons:2.0.5 example app (POST /users, a
# projection form bound by MapDataBinder). The real vulnerable binder evaluates
# the  username[<SpEL>]  key in a StandardEvaluationContext whose type locator
# throws (so T(...) never evaluates) but whose method resolvers work, and it
# never reflects the evaluated value: every such request ends in a generic
# 500 "Invalid property 'username...'" error. Only side effects differ:
#
#   vuln    — recognises exactly two reflective payload shapes and performs
#             their (benign) side effect, then answers the generic 500:
#               ...getMethod("sleep",...).invoke(null,<N>L)   -> sleep N ms
#               ...forName("java.net.URL")...newInstance("<A>".concat("<B>"))
#                  .openStream()                              -> HTTP GET A+B
#             There is NO SpEL engine, NO subprocess and NO file I/O: the only
#             "evaluation" is a regex over the decoded key.
#   patched — 2.0.6+ uses SimpleEvaluationContext (no method resolvers): the
#             same keys answer the same 500 at once, no sleep, no callback.
#   tarpit  — not Spring at all: a WAF/IPS that delays EVERY POST /users by
#             the same 4 s and never evaluates anything (timing control).
import json
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPRINGDATA_MODE", "patched")
VULN_MODE = MODE == "vuln"
TARPIT_MODE = MODE == "tarpit"

SLEEP_RE = re.compile(
    r'#this\.getClass\(\)\.forName\("java\.lang\.Thread"\)\.getMethod\("sleep",'
    r'#this\.getClass\(\)\.forName\("java\.lang\.Long"\)\.TYPE\)\.invoke\(null,(\d+)L\)$'
)
URL_RE = re.compile(
    r'#this\.getClass\(\)\.forName\("java\.net\.URL"\)\.getConstructor\('
    r'#this\.getClass\(\)\.forName\("java\.lang\.String"\)\)'
    r'\.newInstance\("([^"]*)"\.concat\("([^"]*)"\)\)\.openStream\(\)$'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error500(self):
        # Shape of the real Spring Boot error reply (message seen on 2.0.5).
        body = json.dumps({
            "timestamp": "2026-01-01T00:00:00.000+0000",
            "status": 500,
            "error": "Internal Server Error",
            "message": "Invalid property 'username' of bean class "
                       "[com.sun.proxy.$Proxy91]: Getter for property "
                       "'username' threw exception; nested exception is "
                       "java.lang.reflect.UndeclaredThrowableException",
            "path": "/users",
        })
        self._send(500, body, "application/json;charset=UTF-8")

    def do_POST(self):
        if self.path.split("?")[0] != "/users":
            self._send(404, "Not Found")
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")

        if TARPIT_MODE:
            time.sleep(4)
            self._send(403, "Request blocked")
            return

        indexed = False
        for name, _ in urllib.parse.parse_qsl(raw, keep_blank_values=True):
            if not name.startswith("username["):
                continue
            indexed = True
            # MapDataBinder strips "[...]" non-greedily: the key ends at the
            # first "]".
            inner = name[len("username["):].split("]", 1)[0]
            if not VULN_MODE:
                continue
            m = SLEEP_RE.search(inner)
            if m:
                time.sleep(min(int(m.group(1)), 10000) / 1000.0)
                continue
            m = URL_RE.search(inner)
            if m:
                try:
                    urllib.request.urlopen(m.group(1) + m.group(2), timeout=5).read()
                except Exception:
                    pass
        if indexed:
            self._error500()
        else:
            # Ordinary registration: Spring redirects back to the list.
            self.send_response(302)
            self.send_header("Location", "/users")
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_GET(self):
        if self.path.split("?")[0] == "/users":
            self._send(200, "<html><head><title>Users</title></head>"
                            "<body><form method=\"post\">"
                            "<input name=\"username\"/><input name=\"password\"/>"
                            "<input name=\"repeatedPassword\"/></form></body></html>",
                       "text/html;charset=UTF-8")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
