#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("JETTWEB_MODE", "patched")
BYPASS = "'=' 'or'"
HOME = '<html><body><a href="datagetir.php?q=1">Haber</a><form action="index.php"><input name="kelimeara"></form></body></html>'
LOGIN = '<html><body><form method="post" action="login.php"><input type="text" name="kullanici"><input type="password" name="sifre"><input type="submit" name="giris" value="Giris"></form></body></html>'
ADMIN = '<html><body><h1>Yonetim Paneli</h1><a href="cikis.php">Cikis</a></body></html>'
SESSIONS = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        m = re.search(r"PHPSESSID=(\w+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.php"):
            self._send(200, HOME)
        elif path == "/yonetim/login.php":
            self._send(200, LOGIN, [("Set-Cookie", "PHPSESSID=%s; path=/" % os.urandom(8).hex())])
        elif path == "/yonetim/index.php":
            if MODE == "open" or self._sid() in SESSIONS:
                self._send(200, ADMIN)
            else:
                self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(data)
        if urlsplit(self.path).path != "/yonetim/login.php":
            self._send(404, "Not found")
            return
        ok = MODE == "vuln" and form.get("kullanici") == [BYPASS] and form.get("sifre") == [BYPASS]
        if ok and self._sid():
            SESSIONS.add(self._sid())
            self._send(302, "", [("Location", "index.php")])
        else:
            self._send(200, LOGIN)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
