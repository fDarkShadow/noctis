#!/usr/bin/env python3
"""Keydatas plugin mock (CVE-2024-6220).

vuln: 2.5.2 with the default publishing password. changed: 2.5.2, password set by the owner.
patched: 2.6.2, password empty until set. keptdefault: 2.6.2 whose owner saved keydatas.com.
catchall: 2.5.2 readme, and a publishing request that succeeds with any password. other: another plugin's readme."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KEYDATAS_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):] or "/", parse_qs(parts.query, keep_blank_values=True)

    def do_GET(self):
        path, _ = self._route()
        if path == "/wp-content/plugins/keydatas/readme.txt":
            title = "Some Other Collector" if MODE == "other" else "简数采集器"
            return self._send(200, readme(title, "2.6.2" if MODE in ("patched", "keptdefault") else "2.5.2"), "text/plain; charset=UTF-8")
        return self._send(404, "Not found")

    def do_POST(self):
        path, q = self._route()
        form = self._form()
        if path != "/" or q.get("__kds_flag") != ["version"]:
            return self._send(404, "Not found")
        pw = form.get("kds_password", [""])[0]
        if MODE == "patched":
            return self._send(200, '{"rs":0,"code":1403,"data":"password empty","msg":""}')
        if MODE == "catchall" or (pw == "keydatas.com" and MODE in ("vuln", "keptdefault", "other")):
            return self._send(200, '{"rs":1,"code":0,"data":{"php":"8.1.0","plugin":"1.0","wp":"6.5"},"msg":""}')
        return self._send(200, '{"rs":0,"code":1403,"data":"password error","msg":""}')


def readme(title, version):
    return ("\ufeff=== " + title + " ===\nContributors: noctis\nStable tag: " + version +
            "\n\n== Changelog ==\n\n= " + version + " =\n* Release.\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
