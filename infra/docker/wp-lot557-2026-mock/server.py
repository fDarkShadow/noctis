#!/usr/bin/env python3
"""Mock for the lot 557 tests: NocoDB server information, the LMS start page and a WordPress site with rus to lat advanced.

MOCK selects the product, MODE is vuln, patched or other. rtl also takes "noproof" (affected readme, query not
injectable) and "allhit" (every name query answers 200); lms also takes "git" (development build) and "meta" (the
version is only in the page).
"""
import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MODE", "patched")
MOCK = os.environ.get("MOCK", "nocodb")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "other":
            return self._send(200 if url.path == "/" else 404, "<title>Another site</title>")
        if MOCK == "nocodb" and MODE == "old":
            if url.path == "/api/v1/db/meta/nocodb/info":
                doc = {"authType": "jwt", "projectHasAdmin": True, "version": os.environ.get("NC_VERSION") or "0.111.0"}
                return self._send(200, json.dumps(doc, separators=(",", ":")), "application/json")
            return self._send(404, "Not found")
        if MOCK == "nocodb" and url.path == "/api/v2/meta/nocodb/info":
            version = os.environ.get("NC_VERSION") or ("2026.08.0" if MODE == "patched" else "0.265.1")
            doc = {"authType": "jwt", "baseHasAdmin": True, "version": version}
            return self._send(200, json.dumps(doc, separators=(",", ":")), "application/json")
        if MOCK == "lms" and url.path == "/":
            version = {"vuln": "27.0", "meta": "27.0", "git": "28-git"}.get(MODE, "28.0")
            headers = {} if MODE == "meta" else {"X-Powered-By": "LMS/" + version}
            return self._send(200, '<meta name="GENERATOR" content="LMS %s">' % version, headers=headers)
        if MOCK == "rtl":
            if url.path == "/wp-content/plugins/rus-to-lat-advanced/readme.txt":
                version = "1.2" if MODE == "patched" else "1.1"
                return self._send(200, "=== rus to lat advanced ===\nStable tag: %s\n" % version, "text/plain")
            query = urllib.parse.parse_qs(url.query)
            if url.path == "/" and "name" in query:
                value = query["name"][0]
                if MODE == "allhit":
                    return self._send(200, "Hello")
                if MODE == "vuln":
                    m = re.search(r"' OR \((\d+)=(\d+)\)", urllib.parse.unquote(value))
                    if m and m[1] == m[2]:
                        return self._send(301, "", headers={"Location": "/hello-world/"})
                return self._send(404, "Page not found")
            return self._send(200 if url.path == "/" else 404, "<title>Site</title>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
