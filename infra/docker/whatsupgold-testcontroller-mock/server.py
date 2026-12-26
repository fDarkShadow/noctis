#!/usr/bin/env python3
"""WhatsUp Gold diagnostic TestController (vuln | patched | catchall | oldbuild).

oldbuild: no diagnostic route, console release 23.1.2; patched serves release 23.1.3.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WHATSUPGOLD_TEST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        devices = '[{"id":1,"name":"LAB-SERVER","bestState":6,"worstState":6}]'
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/NmConsole/Wug/Test/Devices"):
            return self._send(200, devices, "application/json; charset=utf-8")
        if self.path == "/NmConsole/":
            return self._send(200, "<html><head><title>WhatsUp Gold</title></head></html>", "text/html")
        if self.path == "/NmConsole/app.json":
            release = "23.1.3" if MODE == "patched" else "23.1.2"
            return self._send(200, '{"js":[{"path":"app-%s.js"}]}' % release)
        if self.path.startswith("/NmConsole/"):
            return self._send(401, '{"Message":"Authorization has been denied for this request."}')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
