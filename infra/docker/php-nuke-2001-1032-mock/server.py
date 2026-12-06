#!/usr/bin/env python3
"""PHP-Nuke 5.2 admin.php file-manager copy mock (CVE-2001-1032).

vuln:    admin.php?upload=1 runs copy($userfile, $basedir.$wdir.$userfile_name)
         without an administrator check, then redirects to op=FileManager.
patched: (5.3, `if(($upload) && ($admintest))`) the anonymous upload request only
         gets the administrator login page; nothing is copied.
Files copied under /images/ are then served as text/plain (no PHP execution).
PHP_NUKE_IMAGES_ECHO=1 (see below) is a false-positive control mode.
"""
import os
import posixpath
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PHP_NUKE_MODE", "patched") == "vuln"
# PHP_NUKE_IMAGES_ECHO=1: every /images/* path returns PHP-Nuke source (a server
# answering any path with the same file) — the before-copy control must catch it.
IMAGES_ECHO = os.environ.get("PHP_NUKE_IMAGES_ECHO") == "1"

HEADER = (
    "/************************************************************************/\n"
    "/* PHP-NUKE: Web Portal System                                          */\n"
    "/* ===========================                                          */\n"
    "/*                                                                      */\n"
    "/* Copyright (c) 2001 by Francisco Burzi (fbc@mandrakesoft.com)         */\n"
    "/* http://phpnuke.org                                                   */\n"
    "/************************************************************************/\n"
)
# Files readable by the web server, relative to the install dir (basedir).
FILES = {
    "admin.php": "<?php\n\n" + HEADER + "\nrequire_once(\"mainfile.php\");\n"
                 "$basedir = dirname($SCRIPT_FILENAME);\nif(!$wdir) $wdir=\"/\";\n?>\n",
    "config.php": "<?php\n\n" + HEADER + "\n$dbhost = \"localhost\";\n$dbuname = \"nuke\";\n"
                  "$dbpass = \"mock-secret\";\n$dbname = \"nuke\";\n?>\n",
    "/dev/null": "",
}
LOGIN = ("<html><head><title>My PHP-Nuke Site</title>"
         "<META NAME=\"GENERATOR\" CONTENT=\"PHP-Nuke 5.2 - Copyright 2001 by Francisco Burzi\">"
         "</head><body><center><b>Administration System Login</b><br>"
         "<form action=\"admin.php\" method=\"post\">Admin ID <input type=\"text\" name=\"aid\">"
         "Password <input type=\"password\" name=\"pwd\"><input type=\"hidden\" name=\"op\" value=\"login\">"
         "<input type=\"submit\" value=\"Login\"></form></center></body></html>")

COPIED = {}  # web path -> content
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", hdrs=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (hdrs or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        if u.path == "/admin.php":
            if VULN_MODE and q.get("upload"):
                src = q.get("userfile", "")
                src_key = src if src.startswith("/") else posixpath.normpath(src)
                wdir = q.get("wdir") or "/"
                dest = "/" + posixpath.normpath(wdir + "/" + q.get("userfile_name", "")).lstrip("/")
                if src_key in FILES and dest.startswith("/images/"):
                    with LOCK:
                        COPIED[dest] = FILES[src_key]
                return self._send(302, "", hdrs={"Location": "admin.php?op=FileManager"})
            return self._send(200, LOGIN)
        if u.path.startswith("/images/"):
            with LOCK:
                content = COPIED.get(u.path)
            if content is None and IMAGES_ECHO:
                content = FILES["admin.php"]
            if content is not None:
                return self._send(200, content, ct="text/plain")
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if u.path in ("/", "/index.php"):
            return self._send(200, LOGIN.replace("Administration System Login", "Welcome to PHP-Nuke"))
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
