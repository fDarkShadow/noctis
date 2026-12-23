#!/usr/bin/env python3
# Mock for Joomla Ek Rishta CVE-2018-25351.
# EKRISHTA_MODE: vuln | patched (escaped) | echo (patched, prints the posted name) |
# other (a Joomla sign-in form of another component).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EKRISHTA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/index.php/login/sign-in":
            self._send(404, "Not Found")
            return
        comp = "com_users" if MODE == "other" else "com_ekrishta"
        self._send(200, '<form><input type="hidden" name="option" value="com_users"/><input name="passwd"/></form>'
                   '<form><input name="username"/><input type="password" name="passwd"/>'
                   '<input type="hidden" name="option" value="%s"/><input type="hidden" name="task" value="login"/>'
                   '<input type="hidden" name="0123456789abcdef" value="1"/></form>' % comp,
                   headers=[("Set-Cookie", "sess=abc; path=/")])

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        user = form.get("username", [""])[0]
        token_ok = (form.get("0123456789abcdef") == ["1"] and form.get("task") == ["login"]
                    and "sess=abc" in self.headers.get("Cookie", ""))
        hit = re.search(r"extractvalue\(1,concat\(0x7e,0x6e637473,(\d+)\*(\d+)\)\)", user)
        if MODE == "vuln" and token_ok and hit:
            n = int(hit.group(1)) * int(hit.group(2))
            self._send(500, "XPATH syntax error: '~ncts%d'" % n)
        elif MODE == "echo":
            self._send(200, "Unknown user " + user)
        else:
            self._send(200, "Username and password do not match")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
