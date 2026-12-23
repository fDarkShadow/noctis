#!/usr/bin/env python3
"""Magento 2 extension mock: CVE-2026-79322 (Mageplaza Blog), -79323 (Magefan Blog GraphQL), -79324 (Mageplaza GDPR).

MAGEXT_MODE: vuln, patched (fixed behaviour), other (a site that answers 200 to everything),
redirect (every path redirects to the address book).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAGEXT_MODE", "patched")
VULN = MODE == "vuln"
SLEEP = re.compile(r"^\d+ AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)\w+\)=1$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", f"http://{self.headers.get('Host')}{location}")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "redirect":
            return self._send(302, location="/customer/address/")
        url = urlsplit(self.path)
        if url.path == "/mpblog/post/view":
            value = parse_qs(url.query).get("id", [""])[0]
            if not re.match(r"^1(\D|$)", value):
                return self._send(404, "<html>Not found</html>")
            match = SLEEP.match(value)
            if VULN and match:
                time.sleep(int(match.group(1)))
            return self._send(200, '<html><link href="/static/frontend/Magento/luma/en_US/Mageplaza_Blog/css/blog.css">'
                                   "<h1>Post</h1></html>")
        if url.path.startswith("/customer/address/edit"):
            return self._send(302, location="/customer/account/login/")
        if url.path.startswith("/customer/address/delete"):
            return self._send(302, location="/customer/address/" if VULN else "/customer/account/login/")
        return self._send(404, "<html>Not found</html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, body, "application/json")
        if urlsplit(self.path).path != "/graphql":
            return self._send(404, "<html>Not found</html>")
        query = json.loads(body).get("query", "")
        if not VULN and "author_email" in query:
            return self._send(200, json.dumps({"errors": [{"message":
                'Cannot query field "author_email" on type "BlogComment".'}]}), "application/json")
        return self._send(200, '{"data":{"blogComments":{"total_count":0,"items":[]}}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
