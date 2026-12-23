#!/usr/bin/env python3
"""Newsletters plugin unsubscribe page (CVE-2026-3018). Modes: vuln, patched, slow (every answer is late), nolist."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NEWSLETTERS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/newsletters-lite/readme.txt":
            version = "4.14" if MODE == "patched" else "4.13"
            version = os.environ.get("NEWSLETTERS_VERSION", version)
            if version == "none":
                return self._send(404, "Not found")
            return self._send(200, "=== Newsletters ===\nContributors: contrid\nStable tag: %s\n" % version, "text/plain")
        qs = parse_qs(url.query)
        if url.path == "/" and qs.get("wpmlmethod") == ["unsubscribe"]:
            sql = qs.get("wpmlsubscriber_id", [""])[0]
            return self._send(302, "", headers={"Location": "/?page_id=4&method=unsubscribe&wpmlsubscriber_id=%s"
                                                % sql.replace("%", "%25").replace(" ", "%20").replace("'", "%27").replace("=", "%3D")})
        if url.path == "/" and qs.get("page_id") == ["4"]:
            sql = qs.get("wpmlsubscriber_id", [""])[0]
            m = re.search(r"SLEEP\((\d+)\)", sql)
            if MODE == "slow":
                time.sleep(3)
            elif MODE == "vuln" and m:
                time.sleep(int(m.group(1)))
            return self._send(200, '<div class="newsletters wpmlunsubscribe wpml">Your subscriber record cannot be read, please try again.</div>')
        return self._send(200 if url.path == "/" else 404, "<html><title>blog</title></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
