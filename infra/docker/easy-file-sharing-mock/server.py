#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN_MODE = os.environ.get("EFS_MODE", "patched") == "vuln"

OPTION_INI = "[Server]\r\nPort=80\r\nMaxClients=50\r\nRoot=C:\\EFS Software\\Easy File Sharing Web Server\r\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Easy File Sharing Web Server v4.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if path == "/":
            self._send(200, "<html>Easy File Sharing Web Server</html>", "text/html")
        elif VULN_MODE and path == "/option.ini::$DATA":
            self._send(200, OPTION_INI)
        elif path == "/option.ini":
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
