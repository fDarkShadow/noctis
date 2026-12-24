#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("WJ_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '<title>x - White Jotter</title>{"result":[{"nameZh":"x"}]}')
        if self.path == "/" and MODE != "other":
            return self._send(200, "<html><head><title>White Jotter</title></head></html>")
        roles = '{"code":200,"message":"ok","result":[{"id":1,"name":"sysAdmin","nameZh":"admin","perms":[]}]}'
        if self.path == "/api/admin/role":
            return self._send(200)   # the Shiro filter answers with an empty body
        if self.path == "/api/aaa;/../admin/role":
            if MODE in ("vuln", "other"):
                return self._send(200, roles, "application/json")
            return self._send(400, "Invalid request")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
