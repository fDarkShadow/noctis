#!/usr/bin/env python3
# Mock for CVE-2009-2325 — Clicknet CMS <= 2.1 index.php "side" parameter
# directory traversal: the value is used as a page path under the CMS, so
# "../index" makes the script return its own source (which reads
# $_SERVER['DOCUMENT_ROOT'] and splits paths with explode()).
#
# CLICK_MODE
#   vuln     : side=<path> returns the text of the file it names under the CMS
#              folder (here only index and the page files), a missing one only
#              gives a PHP warning in a 200 reply.
#   patched  : side is looked up in a whitelist of page names; traversal shows the front page.
#   blanket  : returns the index source on every request (tarpit) — the
#              feed's absent-file control must keep it from being reported.
#   honeypot : returns the index source for any side ENDING in "index" — the
#              control path, which ends the same way, must keep it clean.
# CLICK_DIR : folder of the CMS, default "" (web root); any other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CLICK_MODE", "patched")
DIR = os.environ.get("CLICK_DIR", "")
SCRIPT = DIR + "/index.php"

INDEX_SRC = (
    "<?php\n"
    "$root = $_SERVER['DOCUMENT_ROOT'];\n"
    "$parts = explode('/', $_GET['side']);\n"
    "include($root . '/pages/' . $_GET['side'] . '.php');\n"
    "?>\n"
)
FRONT = "<html><body><h1>Clicknet CMS</h1><p>Welcome</p></body></html>"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        side = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "side":
                side = v
        if MODE == "blanket":
            self._send(200, INDEX_SRC)
            return
        if MODE == "honeypot":
            self._send(200, INDEX_SRC if (side or "").endswith("index") else FRONT)
            return
        if side is None or MODE != "vuln":
            self._send(200, FRONT)
            return
        # vuln: the page file is read relative to <root>/pages/
        full = posixpath.normpath("/pages/" + side)
        if full == "/index":
            self._send(200, INDEX_SRC)
        elif full in ("/pages/home", "/pages/about"):
            self._send(200, FRONT)
        else:
            self._send(200, "<br />\n<b>Warning</b>:  include(%s) failed to open stream: No such file or directory in <b>index.php</b> on line <b>4</b><br />\n" % side)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
