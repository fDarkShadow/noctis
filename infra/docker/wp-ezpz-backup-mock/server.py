#!/usr/bin/env python3
# Mock for the WordPress EZPZ One Click Backup ezpz-archive-cmd.php cmd command execution.
#
# EZPZ_MODE
#   vuln    : the script runs "echo X$((a*b))>../backups/file" and "rm ../backups/file" found in cmd; the backups are served back.
#   patched : the script answers 200 but cmd is not executed.
#   echo    : every URL answers 200 with the request line reflected (nothing is evaluated).
# EZPZ_DIR : WordPress folder, default "" (web root); other folders answer 404.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("EZPZ_MODE", "patched")
DIR = os.environ.get("EZPZ_DIR", "")
BASE = DIR + "/wp-content/plugins/ezpz-one-click-backup/"
FILES = {}
ECHO = re.compile(r"^echo (\S+?)\$\(\((\d+)\*(\d+)\)\)>\.\./backups/([A-Za-z0-9._-]+)$")
RM = re.compile(r"^rm \.\./backups/([A-Za-z0-9._-]+)$")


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
        if MODE == "echo":
            self._send(200, "<html><body>" + unquote_plus(self.path) + "</body></html>")
            return
        if parts.path == BASE + "functions/ezpz-archive-cmd.php":
            cmd = dict(parse_qsl(parts.query, keep_blank_values=True)).get("cmd", "")
            if MODE == "vuln":
                m = ECHO.match(cmd)
                if m:
                    FILES[m.group(4)] = m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n"
                m = RM.match(cmd)
                if m:
                    FILES.pop(m.group(1), None)
            self._send(200, "")
        elif parts.path.startswith(BASE + "backups/") and parts.path[len(BASE + "backups/"):] in FILES:
            self._send(200, FILES[parts.path[len(BASE + "backups/"):]], "text/plain")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
