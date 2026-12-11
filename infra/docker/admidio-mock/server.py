#!/usr/bin/env python3
# Mock for CVE-2008-5209 — Admidio <= 1.4.8 adm_program/modules/download/get_file.php
# (reconstructed from the advisory: the file parameter is appended to the
# download folder adm_my_files/download/<folder>/ without stripping "../", so
# the configuration adm_config/config.php and any readable file are returned;
# a missing file only gives an error page in a 200 reply).
#
# ADMIDIO_MODE
#   vuln    : serves the file the traversal resolves to.
#   patched : 1.4.9 — the file parameter is validated, an error page comes back.
#   blanket : a tarpit that prints the configuration on every request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake configuration for any file ENDING in
#             adm_config/config.php — the control path must keep it clean.
# ADMIDIO_FILES
#   both (default) : config.php and /etc/passwd exist.
#   passwd         : the configuration is elsewhere, only /etc/passwd exists.
# ADMIDIO_DIR
#   install folder, default "/admidio" ("" for the web root); other paths 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ADMIDIO_MODE", "patched")
FILES_MODE = os.environ.get("ADMIDIO_FILES", "both")
DIR = os.environ.get("ADMIDIO_DIR", "/admidio")
SCRIPT = DIR + "/adm_program/modules/download/get_file.php"
ROOT = "/var/www/html" + DIR
BASE = ROOT + "/adm_my_files/download"

CONFIG = (
    "<?php\n"
    "/******************************************************************************\n"
    " * Configuration file of Admidio\n"
    " * Module-Owner: Admidio Team\n"
    " ***************************************************************************/\n"
    "$g_adm_srv  = \"localhost\";\n"
    "$g_adm_usr  = \"admidio\";\n"
    "$g_adm_pw   = \"mock-not-a-secret\";\n"
    "$g_forum_pw = \"mock-not-a-secret\";\n"
    "?>\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}
if FILES_MODE == "both":
    FILES[ROOT + "/adm_config/config.php"] = CONFIG

ERROR_PAGE = "<html><body><div class=\"errorMsg\">The requested file could not be found.</div></body></html>"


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
        folder, name = "", ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "file":
                name = v
            elif k == "folder":
                folder = v
        if MODE == "blanket":
            self._send(200, CONFIG)
            return
        if MODE == "honeypot":
            if name.replace("\\", "/").endswith("adm_config/config.php"):
                self._send(200, CONFIG)
            else:
                self._send(200, ERROR_PAGE)
            return
        if MODE != "vuln":
            self._send(200, ERROR_PAGE)
            return
        path = posixpath.normpath(BASE + "/" + folder + "/" + name)
        content = FILES.get(path)
        self._send(200, content if content is not None else ERROR_PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
