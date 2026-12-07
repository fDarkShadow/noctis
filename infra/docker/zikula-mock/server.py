#!/usr/bin/env python3
"""Zikula mock — CVE-2016-9835 (jcss.php backslash traversal, Windows).

ZIKULA_MODE:
  vuln       1.3.10 on Windows — "\\" survives in f, so ..\\..\\jcss.php resolves to the real
             jcss.php (readable, not a cache entry -> 500 "Corrupted file"); other names -> 400
  patched    1.3.11 — backslashes are stripped, nothing leaves Theme_cache -> 400 for all
  linux      1.3.10 on Linux — "\\" is not a separator, never traverses -> 400 for all
  blanket    answers 500 "Corrupted file" to every f (catch-all) — the absent-file control must reject it
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ZIKULA_MODE", "patched")
PREFIX = os.environ.get("ZIKULA_DIR", "")  # install prefix, "" = web root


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
        u = urlsplit(self.path)
        if u.path != PREFIX + "/jcss.php":
            return self._send(404, "Not found")
        f = parse_qs(u.query).get("f", [""])[0]
        if not f:
            return self._send(404, "")
        f = f.replace("/", "")
        if MODE == "blanket":
            return self._send(500, "ERROR: Corrupted file.")
        if MODE == "patched":
            f = f.replace("\\", "")
        if MODE == "vuln" and re.fullmatch(r"(\.\.\\){2,}jcss\.php", f):
            return self._send(500, "ERROR: Corrupted file.")
        return self._send(400, "ERROR: Requested file not readable.")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
