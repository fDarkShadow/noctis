#!/usr/bin/env python3
"""Backup Migration progress log handler (CVE-2024-32686).

MOCK_MODE: vuln (1.4.3, expired log) | fresh (1.4.3, log served) | empty (1.4.3, no backup yet) |
french (1.4.3, expired log, translated notice) | patched (1.4.4, key required) | blocked (1.4.3 readme, handler filtered) | other (no plugin) |
catchall (the expiry notice as text on every path). MOCK_DIR: install sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
VERSION = "1.4.4" if MODE == "patched" else "1.4.3"
EXPIRED = "Due to security reasons access to this file is disabled at this moment.\nHuman readable: file expired."
FRENCH = "Pour des raisons de sécurité, l’accès à ce fichier est actuellement désactivé."
CACHE = "must-revalidate, post-check=0, pre-check=0"
LOG = "[INFO] Backup started\n\n[DOWNLOAD GENERATED] File downloaded on (server time): 2026-01-02 03:04:05\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", cache=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if cache:
            self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, EXPIRED, "text/plain;charset=UTF-8")
        url = urlsplit(self.path)
        if MODE != "other" and url.path == DIR + "/wp-content/plugins/backup-backup/readme.txt":
            return self._send(200, "=== Backup Migration ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != DIR + "/":
            return self._send(404, "Not found")
        q = parse_qs(url.query)
        known = q.get("backup-migration") == ["PROGRESS_LOGS"] and q.get("progress-id") == ["latest.log"] and "backup-id" in q
        if known and MODE in ("vuln", "fresh", "empty", "french"):
            body = {"vuln": EXPIRED, "fresh": LOG, "empty": "", "french": FRENCH}[MODE]
            return self._send(200, body, "text/plain;charset=UTF-8", CACHE)
        self._send(200, "<html><title>Blog</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
