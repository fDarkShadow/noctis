#!/usr/bin/env python3
# Mock for the WiseGiga NAS default guest login (/webfolder/login_check.php).
#
# WISEGIGA_MODE
#   vuln    : the default guest login gets the redirect page with the PASSWORD / org_name cookies; other logins get an error page.
#   patched : the guest account is gone — every login gets the error page.
#   blanket : every login gets the redirect page and cookies — the random-account control must keep it from being reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("WISEGIGA_MODE", "patched")

OK = "<html><head></head><body><script language=\"JavaScript\">\nlocation.href='main.php';\n</script></body></html>"
BAD = "<html><body><script language=\"JavaScript\">\nalert('Login failed');\nhistory.back();\n</script></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        if self.path.split("?")[0] != "/webfolder/login_check.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True))
        guest = form.get("id") == "guest" and form.get("passwd") == "guest09#$"
        if MODE == "blanket" or (MODE == "vuln" and guest):
            name = form.get("id", "guest") if MODE == "blanket" else "guest"
            self._send(200, OK, ["PASSWORD=guest; path=/", "org_name=guest; path=/"])
        else:
            self._send(200, BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
