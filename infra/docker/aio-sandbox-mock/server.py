#!/usr/bin/env python3
"""AIO Sandbox API-key gateway. AIO_MODE: vuln | patched | open | lookalike | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AIO_MODE", "patched")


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
            return self._send(200, '{"success":true,"data":"ok"}', "application/json")
        static = self.path if MODE == "vuln" else path
        exempt = static.endswith((".js", ".css", ".json", ".png", ".ico"))
        if MODE != "open" and not exempt:
            return self._send(401, "<html><head><title>401 Authorization Required</title></head></html>")
        if MODE == "lookalike":
            return self._send(200, '{"success":true,"data":"ok"}', "application/json")
        if path == "/v1/sandbox":
            return self._send(200, '{"success":true,"message":"Environment information retrieved",'
                              '"data":"## System Environment (v1.11.0):\\n- User: gem"}', "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
