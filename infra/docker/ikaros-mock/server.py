#!/usr/bin/env python3
"""Ikaros Spring Boot Actuator mock (CVE-2026-156925).

IKAROS_VERSION  version announced by /actuator/info (default 1.2.6)
IKAROS_MODE     vuln    /actuator/** outside any security chain: info + endpoint link map answer 200 anonymously
                patched fixed build: every /actuator route answers 401 Not Authenticated
                other   another Spring Boot application with an open actuator (no Ikaros build info)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("IKAROS_VERSION", "1.2.6")
MODE = os.environ.get("IKAROS_MODE", "patched")
NAMES = ["beans", "conditions", "configprops", "env", "info", "loggers", "threaddump", "mappings", "health", "metrics"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/vnd.spring-boot.actuator.v3+json" if code == 200 else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        if not path.startswith("/actuator"):
            return self._json(404, {"status": 404, "error": "Not Found"})
        if MODE == "patched":
            return self._json(401, {"exception": "org.springframework.security.authentication.AuthenticationCredentialsNotFoundException",
                                    "message": "Not Authenticated"})
        if path == "/actuator":
            links = {"self": {"href": "http://x/actuator", "templated": False}}
            for n in NAMES:
                links[n] = {"href": "http://x/actuator/" + n, "templated": False}
            return self._json(200, {"_links": links})
        if path == "/actuator/info":
            if MODE == "other":
                return self._json(200, {"build": {"artifact": "shop", "name": "shop", "version": VERSION, "group": "com.example.shop"}})
            return self._json(200, {"build": {"artifact": "server", "name": "server", "time": "2026-11-13T17:46:55.930Z",
                                              "version": VERSION, "group": "run.ikaros.server"}})
        self._json(404, {"status": 404, "error": "Not Found"})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
