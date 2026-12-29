#!/usr/bin/env python3
"""Reflection pages for CVE-2025-5528 (Sassy Social Share), CVE-2025-56154 (HTMLy) and CVE-2025-5770 (WSO2).

APP: sassy | htmly | wso2. MODE: vuln | patched | other (another site echoing the value) |
noreflect (sassy only: affected readme, no popup),
escaped (sassy only: affected readme, popup escapes the quote) | old (sassy only: 3.3.69, before the flaw).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

APP = os.environ.get("APP", "sassy")
MODE = os.environ.get("MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if MODE == "other":
            return self._send(200, "<html><body>" + unquote(self.path) + "</body></html>")
        getattr(self, APP)(url, query)

    def sassy(self, url, query):
        if url.path == "/wp-content/plugins/sassy-social-share/readme.txt":
            version = {"patched": "3.3.76", "old": "3.3.69"}.get(MODE, "3.3.75")
            return self._send(200, "=== Social Sharing Plugin - Sassy Social Share ===\nStable tag: " + version +
                              "\n\n== Changelog ==\n\n= " + version + " =\n* Fix\n")
        value = query.get("heateor_mastodon_share", [""])[0]
        if url.path != "/" or MODE in ("noreflect", "old") or not value.startswith("https://mastodon.social/share?text="):
            return self._send(200 if url.path == "/" else 404, "<html><body>blog</body></html>")
        quote = "\\'" if MODE in ("patched", "escaped") else "&#039;"
        value = value.replace("<", "").replace(">", "").replace('"', "").replace("'", quote)
        self._send(200, "<input type=\"button\" onclick=\"var heateorMastodonAnchor = '" + value + "';\">")

    def htmly(self, url, query):
        version = "v3.0.9" if MODE == "patched" else "v3.0.8"
        head = '<html><head><meta name="generator" content="HTMLy ' + version + '" /></head><body>'
        if not url.path.startswith("/author/"):
            return self._send(404, head + "not found</body></html>")
        if MODE == "patched":
            return self._send(404, head + "This page doesn't exist!</body></html>")
        self._send(200, head + '<h1 class="title">' + unquote(url.path[len("/author/"):]) + "</h1></body></html>")

    def wso2(self, url, query):
        if url.path != "/authenticationendpoint/select_org.jsp" or "orgCount" not in query:
            return self._send(404, "not found")
        name = query.get("org_1", [""])[0]
        if MODE == "patched":
            name = html.escape(name)
        self._send(200, '<h2>Select Your Organization</h2><form id="pin_form"><label>' + name +
                   ' : </label> <label>noctis</label><input name="sessionDataKey" value="noctis"></form>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
