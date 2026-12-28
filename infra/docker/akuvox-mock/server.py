#!/usr/bin/env python3
"""Akuvox intercom mock: web API on 80, video stream on 8080 (no picture data is served).

AKUVOX_MODE: vuln (stream open) | patched (stream asks for credentials).
MOCK_MODE: (empty) | easyhttp (identified by the video server header, no web API)
           | othercam (open stream that is not an Akuvox) | catchall (every path is a stream)
"""
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("AKUVOX_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.30"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "easyhttp" and self.server.server_port == 8080:
            return "EasyHttpServer"
        return "lighttpd/1.4.30"

    def _send(self, code, ct, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _route(self):
        if self.server.server_port == 8080:
            if MODE == "catchall" or self.path == "/video.cgi":
                if VULN:
                    return self._send(200, "multipart/x-mixed-replace; boundary=frame")
                return self._send(401, "text/html", [("WWW-Authenticate", 'Digest realm="HTTP API"')])
            return self._send(404, "text/html")
        if self.path == "/api/system/info" and MODE not in ("easyhttp", "othercam"):
            return self._send(401, "text/html", [("WWW-Authenticate", 'Digest realm="HTTP API"')])
        return self._send(404, "text/html")

    def do_GET(self):
        self._route()

    def do_HEAD(self):
        self._route()


if __name__ == "__main__":
    video = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    threading.Thread(target=video.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
