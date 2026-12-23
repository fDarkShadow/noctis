#!/usr/bin/env python3
# Mock of the Jettweb news and rent-a-car scripts (CVE-2019-25488, -25510, -25511, -25513, -25518).
# JETTWEB_MODE
#   vuln     : parameters reach the database (sleep runs, UNION row printed, login bypassed).
#   patched  : parameters are escaped.
#   slow     : every reply is slow, whatever it carries.
#   tarpit   : any request with SQL syntax gets the same long delay.
#   reflect  : the request is echoed back in the page.
#   open     : the administration page is public (no login needed).
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("JETTWEB_MODE", "patched")
LOGGED = set()
LOGIN = (
    '<html><form method="post" action="admingiris.php">'
    '<input type="text" name="kadi"><input type="password" name="sifre">'
    '<input type="submit" name="giris" value="Giris"></form></html>'
)
ADMIN = '<html><h1>Yonetim Paneli</h1><a href="cikis.php">Cikis</a></html>'
# parameter carrying the injection, per path
SINKS = {
    "/datagetir.php": "q",
    "/arama.php": "poll",
    "/admin/index.php": "id",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        m = re.search(r"PHPSESSID=([a-z0-9]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else None

    def _handle(self, form):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        params.update(form)
        if MODE == "slow":
            time.sleep(4)
        if MODE == "reflect":
            return self._send(200, unquote_plus(self.path) + " " + " ".join(form.values()))
        if MODE == "tarpit" and "SELECT" in " ".join(params.values()):
            time.sleep(6)
        if url.path == "/yonetim/admingiris.php":
            if self.command == "GET":
                sid = os.urandom(8).hex()
                return self._send(200, LOGIN, [("Set-Cookie", "PHPSESSID=%s; path=/" % sid)])
            if MODE == "vuln" and params.get("kadi") == params.get("sifre") == "'=' 'or'":
                LOGGED.add(self._session())
                return self._send(302, "", [("Location", "index.php"), ("Set-Cookie", "lang=tr; path=/")])
            return self._send(200, LOGIN)
        if url.path == "/yonetim/index.php":
            if MODE == "open" or self._session() in LOGGED:
                return self._send(200, ADMIN)
            return self._send(302, "", [("Location", "admingiris.php")])
        if url.path == "/fonksiyonlar.php":
            m = re.search(r"CONCAT\(0x6e6f63746973,\((\d+)\*(\d+)\),0x656e64\)", params.get("videoid", ""))
            row = ""
            if m and MODE == "vuln":
                row = "<li>noctis%dend</li>" % (int(m.group(1)) * int(m.group(2)))
            return self._send(200, "<ul>%s</ul>" % row)
        if url.path in SINKS:
            quote = "" if url.path == "/admin/index.php" else "'"
            pattern = r"^0%s OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)=2" % quote
            m = re.search(pattern, params.get(SINKS[url.path], ""))
            if m and MODE == "vuln":
                time.sleep(int(m.group(1)) * (2 if MODE == "vuln" and os.environ.get("JETTWEB_QUERIES") == "2" else 1))
            return self._send(200, "<html><body></body></html>")
        self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
