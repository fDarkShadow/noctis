#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("PROGAUGE_MODE", "patched") == "vuln"
HELLO = b'E\0Locator\0Hello\0["ZeroCopy","FileSystem","Processes","Locator"]\0\x03\x01'
TITLE = os.environ.get("MOCK_TITLE", "ProGauge MagLink LX")


def tcf():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 1534))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        try:
            if VULN_MODE:
                conn.sendall(HELLO)
            conn.settimeout(2)
            conn.recv(1024)
        except OSError:
            pass
        conn.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("latin-1"))

    def do_GET(self):
        self._send(200, "<html><head><title>%s</title></head><body></body></html>" % TITLE)


if __name__ == "__main__":
    # a fixed console accepts the connection without greeting an anonymous client
    threading.Thread(target=tcf, daemon=True).start()
    serve(Handler, HTTPServer)
