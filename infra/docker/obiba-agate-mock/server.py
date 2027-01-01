#!/usr/bin/env python3
"""OBiBa Agate sign-in page and favicon mock. AGATE_MODE: vuln (old favicon), patched (another favicon), other (old favicon on another application). The vulnerable favicon is the file of the official 3.2.0 tag."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AGATE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/signin":
            if MODE == "other":
                return self._send(200, '<body id="login"><script src="/assets/js/app.js"></script>', "text/html")
            return self._send(200, '<title>Agate | Sign in</title><body id="signin-page"><script src="/assets/js/agate.js"></script>', "text/html")
        if path == "/favicon.ico":
            if MODE == "patched":
                return self._send(200, b"another icon", "image/x-icon")
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon-3.2.0.ico"), "rb") as f:
                return self._send(200, f.read(), "image/x-icon")
        return self._send(404, "Not found", "text/plain")

class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
