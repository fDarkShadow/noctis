#!/usr/bin/env python3
# Mock for IceWarp WebMail <= 10.4.3 PDA raw.php phpinfo() disclosure.
#   vuln    : GET /webmail/pda/controller/raw.php returns a phpinfo() page.
#   patched : same banner, raw.php answers 404.
#   echo    : every /webmail/pda/controller/*.php returns a phpinfo() page (control must discard it).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ICEWARP_MODE", "patched")

PHPINFO = (b"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>"
           b"<table><tr class=\"h\"><td><h1 class=\"p\">PHP Version 5.3.8</h1></td></tr></table>"
           b"</body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "IceWarp/10.4.3"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, "<html><body>IceWarp</body></html>")
        elif MODE == "vuln" and path == "/webmail/pda/controller/raw.php":
            self._send(200, PHPINFO)
        elif MODE == "echo" and path.startswith("/webmail/pda/controller/"):
            self._send(200, PHPINFO)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
