#!/usr/bin/env python3
# Mock for MLflow CVE-2025-11200 and CVE-2025-11201 (version read).
# MLFLOW_MODE: auth (basic-auth on: APIs and /version answer 401, /static-files/ public)
# | noauth | other (unrelated app). MLFLOW_VERSION sets the announced release.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MLFLOW_MODE", "auth")
VERSION = os.environ.get("MLFLOW_VERSION", "2.21.3")
INDEX = ('<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>MLflow</title>'
         '<script defer="defer" src="static-files/static/js/main.18ee9fcb.js"></script></head>'
         '<body><div id="root"></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other":
            self._send(200, "<html><head><title>Other</title></head><body>2.21.3</body></html>")
        elif path == "/static-files/index.html":
            self._send(200, INDEX)
        elif path == "/static-files/static/js/main.18ee9fcb.js":
            self._send(200, '!function(){var a="%s",s="https://www.mlflow.org/docs/latest";}();' % VERSION,
                       "text/javascript; charset=utf-8")
        elif MODE == "auth":
            self._send(401, "You are not authenticated.", headers=[("WWW-Authenticate", 'Basic realm="mlflow"')])
        elif path == "/":
            self._send(200, INDEX)
        elif path == "/version":
            self._send(200, VERSION)
        elif path == "/api/2.0/mlflow/experiments/search":
            self._send(200, '{"experiments": []}', "application/json")
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
