#!/usr/bin/env python3
# Mock for CVE-2009-0645 — Jaws <= 0.8.8 install/upgrade index.php language traversal
# (reconstructed from the advisory: the language POST parameter is joined to a
# fixed suffix and included; "../" plus %00 (PHP < 5.3.4, magic_quotes_gpc off)
# cuts the suffix off and prints any file the web server user can read; a missing
# file only gives PHP's include warnings in a 200 reply).
#
# JAWS_MODE
#   vuln      : install/ and upgrade/ include the raw language value, front page shows "Jaws 0.8.8".
#   noinstall : install/ and upgrade/ folders removed (404), front page still shows "Jaws 0.8.8"
#               — the feed's version-banner fallback.
#   patched   : Jaws 0.8.9 — the language value is reduced to a known name, nothing is included.
#   blanket   : prints /etc/passwd on every POST — the absent-file control must keep it from being reported.
#   honeypot  : fake /etc/passwd for any language ENDING in etc/passwd — the control path must stop it.
# JAWS_OS   linux (default) | windows (only c:/windows/win.ini exists)
# JAWS_DIR  install folder, default "/jaws"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("JAWS_MODE", "patched")
OS = os.environ.get("JAWS_OS", "linux")
DIR = os.environ.get("JAWS_DIR", "/jaws")
VERSION = "0.8.9" if MODE == "patched" else "0.8.8"
SCRIPT_DIR = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(lang):
    """Resolve language the way the include does: fixed suffix cut by a NUL."""
    lang = lang.split("\x00", 1)[0] if "\x00" in lang else lang + ".php"
    p = lang.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        full = low if low.startswith("/") else SCRIPT_DIR[2:].lower() + "/install/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/install/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


class Handler(BaseHTTPRequestHandler):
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
        path = self.path.split("?", 1)[0]
        if path == DIR + "/index.php" or (DIR == "" and path == "/"):
            self._send(200, "<html><head><meta name=\"generator\" content=\"Jaws %s\" />"
                       "<title>My site</title></head><body>Welcome</body></html>" % VERSION)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        path = self.path.split("?", 1)[0]
        if path not in (DIR + "/install/index.php", DIR + "/upgrade/index.php") or MODE == "noinstall":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = ""
        for k, v in parse_qsl(raw, keep_blank_values=True):
            if k == "language":
                lang = v
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            ok = lang.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd")
            self._send(200, PASSWD if ok else "")
        elif MODE != "vuln":
            self._send(200, "<html><body>Jaws installer</body></html>")
        else:
            content = lookup(lang)
            if content is None:
                self._send(200, "<br />\n<b>Warning</b>:  include(%s.php): failed to open stream: "
                           "No such file or directory in <b>%s/install/index.php</b> on line <b>41</b><br />\n"
                           % (lang, SCRIPT_DIR))
            else:
                self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
