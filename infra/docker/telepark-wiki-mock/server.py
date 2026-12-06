#!/usr/bin/env python3
# Mock for CVE-2009-4088 — Telepark.wiki <= 2.4.23 getjs.php / getcsslocal.php
# directory traversal.
#
# The real scripts (as quoted in the Abysssec advisory, exploit-db 10101) do
#     $js=$_GET['js'];                       (getcsslocal.php: $css=$_GET['css'])
#     $filepath=str_replace(basename($_SERVER['PHP_SELF']),"",__FILE__);
#     $fp=@fopen($filepath.$js,"r");  ...read it all...  then print it
# so "../" sequences (relative to the wiki folder) read any file the web
# server user can read; a missing file gives an empty reply (fopen is
# silenced). 2.4.25 adds
#     $fileinfo=pathinfo($filepath.$js);
#     if ($fileinfo['extension']!="js") die();     (css for getcsslocal.php)
#
# TELEPARK_MODE
#   vuln    : the 2.4.23 code above.
#   patched : the 2.4.25 extension check — anything not ending in .js / .css
#             gets an empty reply.
#   blanket : a tarpit that prints /etc/passwd on every request to the two
#             scripts — the feed's absent-file control must keep it from being
#             reported.
#   honeypot: serves a fake /etc/passwd for any parameter ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# TELEPARK_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# TELEPARK_GETJS
#   "1" (default); "0" removes getjs.php (404), so only getcsslocal.php can
#   be read — exercises the feed's getcsslocal.php pass.
# TELEPARK_DIR
#   path of the wiki folder, default "/Telepark.wiki"; every other path
#   answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TELEPARK_MODE", "patched")
OS = os.environ.get("TELEPARK_OS", "linux")
DIR = os.environ.get("TELEPARK_DIR", "/Telepark.wiki")
SCRIPTS = {
    DIR + "/getjs.php": ("js", "js", "text/javascript"),
    DIR + "/getcsslocal.php": ("css", "css", "text/css"),
}
if os.environ.get("TELEPARK_GETJS", "1") == "0":
    del SCRIPTS[DIR + "/getjs.php"]
if OS.startswith("windows"):
    WIKI_DIR = "c:/inetpub/wwwroot" + DIR
else:
    WIKI_DIR = "/var/www/html" + DIR

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
SITE_JS = "function wikiInit(){return true;}\n"
SITE_CSS = "body{font-family:Verdana,sans-serif;}\n"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
for rel, text in (("/js/wiki.js", SITE_JS), ("/css/wiki.css", SITE_CSS)):
    key = WIKI_DIR + rel
    FILES[key.lower() if OS.startswith("windows") else key] = text


def lookup(name):
    """fopen($filepath.$name): $filepath is the wiki folder with a trailing "/"."""
    p = (WIKI_DIR + "/" + name).replace("\\", "/")
    if OS.startswith("windows"):
        return FILES.get("c:" + posixpath.normpath("/" + p[2:].lower().lstrip("/")))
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
        parts = urlsplit(self.path)
        if parts.path not in SCRIPTS:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        param, ext, ct = SCRIPTS[parts.path]
        value = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == param:
                value = v
        if MODE == "blanket":
            self._send(200, PASSWD, ct)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if value.replace("\\", "/").endswith("etc/passwd") else "", ct)
            return
        if MODE != "vuln" and posixpath.splitext(value)[1].lstrip(".") != ext:
            # 2.4.25: if ($fileinfo['extension']!="js") die();
            self._send(200, "", ct)
            return
        content = lookup(value)
        self._send(200, content or "", ct)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
