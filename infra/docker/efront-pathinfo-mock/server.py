#!/usr/bin/env python3
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# EFRONT_MODE: vuln (path info echoed raw), patched (escaped), echo (every URL echoed raw), nogate (no eFront text)
MODE = os.environ.get("EFRONT_MODE", "patched")
DIR = os.environ.get("EFRONT_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = unquote(self.path)
        title = "login" if MODE == "nogate" else "eFront login"
        if MODE == "echo":
            return self._send(200, "<html>%s %s</html>" % (title, p))
        if p == DIR + "/index.php":
            return self._send(200, "<html>%s</html>" % title)
        if p.startswith(DIR + "/index.php/"):
            info = p[len(DIR + "/index.php"):]
            if MODE not in ("vuln", "nogate"):
                info = info.replace("<", "&lt;").replace(">", "&gt;")
            return self._send(200, "<html>%s <a href='%s'>x</a></html>" % (title, info))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
