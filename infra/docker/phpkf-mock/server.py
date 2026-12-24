#!/usr/bin/env python3
import json
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

# Inert mock of the phpKF sequence of Exploit-DB 50610; no PHP runs.
# MODE: vuln | patched (rename to .php refused) | noregister | other
MODE = os.environ.get("PHPKF_MODE", "patched")
USERS, FILES = {}, {}
TOKEN = "0123456789abcdef"
UPLOAD = "/phpkf-bilesenler/yukleme/index.php"
FOLDER = "/phpkf-dosyalar/yuklemeler/"

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin-1")


class Handler(Base):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/index.php":
            title = "Welcome" if MODE == "other" else "Home - phpKF CMS"
            return self._send(200, "<html><title>%s</title><body></body></html>" % title)
        name = path[len(FOLDER):] if path.startswith(FOLDER) else ""
        if name.endswith(".php") and name in FILES:
            m = re.search(r"echo 'NOCTIS'\.\((\d+)\+(\d+)\); @unlink\(__FILE__\);", FILES.pop(name))
            return self._send(200, "NOCTIS%d" % (int(m[1]) + int(m[2])) if m else "")
        self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self._body()
        form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/phpkf-bilesenler/kayit_yap.php":
            if MODE != "noregister":
                USERS[form.get("kullanici_adi")] = form.get("sifre")
            return self._send(200, "ok")
        if path == "/uye-giris.php":
            user = form.get("kullanici_adi")
            if user in USERS and USERS[user] == form.get("sifre"):
                return self._send(302, "", headers=[("Set-Cookie", "kullanici_kimlik=%s; path=/" % TOKEN),
                                                    ("Location", "/index.php")])
            return self._send(200, "login failed")
        if path != UPLOAD:
            return self._send(404, "Not found")
        if "kullanici_kimlik=%s" % TOKEN not in self.headers.get("Cookie", ""):
            return self._send(200, "You can not upload files!")
        if self.headers.get("DOSYA-ADI"):
            name = self.headers["DOSYA-ADI"]
            if not name.endswith(".png"):
                return self._send(200, "not allowed")
            FILES[name] = body
            return self._send(200, "yuklendi")
        if "yenidenadlandir" in form:
            old, _, new = form["yenidenadlandir"].partition("|")
            if old not in FILES or (MODE == "patched" and not new.endswith(".png")):
                return self._send(200, "Name could not be changed")
            FILES[new] = FILES.pop(old)
            return self._send(200, "Name successfully changed...")
        self._send(200, "<div><b>Folder:</b> %s </div>" % FOLDER)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
