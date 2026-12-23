#!/usr/bin/env python3
import base64, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# BMI_MODE: vuln | patched (1.2.9: no log at the fixed path) | htaccess (files refused) |
# translated (German log) | gone (log public, archive removed) | catchall (200 text/html everywhere). BMI_DIR: install sub-directory.
MODE = os.environ.get("BMI_MODE", "patched")
DIR = os.environ.get("BMI_DIR", "")
NAME = "BM_Backup_2026-01-02_03_04_05_AbCdEfGh.zip"
STORE = "backup-migration-Zz19qW0pLm"
CONFIG = '{"STORAGE::DIRECT::URL":"false","STORAGE::LOCAL::PATH":"\\/var\\/www\\/html\\/wp-content\\/%s"}' % STORE
LOG = ("[2026-01-02 03:04:00] [LOG] Creating backup \n"
       "[2026-01-02 03:04:05] [LOG] New backup created and its name is: BM_Backup_2025-12-01_00_00_00_old.zip\n"
       "[2026-01-02 03:04:05] [LOG] New backup created and its name is: %s\n") % NAME


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html>Home</html>")
        base = DIR + "/wp-content/"
        if MODE == "htaccess" and self.path.startswith(base):
            return self._send(403, "Forbidden")
        if self.path == base + "backup-migration/config.json":
            return self._send(200, CONFIG, "application/json")
        if self.path == base + "backup-migration/complete_logs.log" and MODE != "patched":
            log = LOG.replace("New backup created and its name is", "Ein neues Backup erstellt") if MODE == "translated" else LOG
            return self._send(200, log, "text/plain")
        if self.path == base + STORE + "/backups/" + NAME and MODE in ("vuln", "translated"):
            return self._send(200, b"PK\x03\x04", "application/zip")
        self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
