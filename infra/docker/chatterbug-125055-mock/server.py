#!/usr/bin/env python3
"""Chatterbug Forms mock (CVE-2026-125055). MOCK_MODE: vuln (1.0.2), patched (1.1),
captcha (1.0.2 with a captcha), noform (1.0.2 without a published form), other (another plugin)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        path = self.path
        version = "1.1" if MODE == "patched" else "1.0.2"
        if path == "/wp-content/plugins/chatterbug-forms/readme.txt" and MODE != "other":
            return self._send(200, "=== Chatterbug Forms ===\nStable tag: %s\n" % version, "text/plain")
        if path.startswith("/?rest_route=/wp/v2/pages") and MODE not in ("noform", "other"):
            link = "http:\\/\\/shop.example\\/?page_id=4"
            return self._send(200, '[{"link":"%s","content":{"rendered":"<form id=\\"abc123\\"><input id=cbforms-nonce-abc123 >"}}]' % link)
        if path.startswith("/?rest_route="):
            return self._send(200, "[]")
        if path == "/?page_id=4" and MODE not in ("noform", "other"):
            return self._send(200, self._page(""), "text/html")
        if path == "/":
            return self._send(200, "<html><meta name='robots' content='max-image-preview:large'></html>", "text/html")
        self._send(404, "Not found", "text/plain")

    def _page(self, message):
        return ("<html><meta name='robots' content='x'>" + message + "<form id=\"abc123\"></form><script>"
                "formmetastring='{\"formid\":\"abc123\",\"postid\":4}'; jQuery('#cbforms-nonce-abc123').val('a536c255fa');</script></html>")

    def do_POST(self):
        body = self._body()
        if self.path != "/?page_id=4" or MODE in ("noform", "other"):
            return self._send(404, "Not found", "text/plain")
        if 'name="cbforms-nonce"\r\n\r\na536c255fa' not in body or "cbforms-submission" not in body or 'name="file[]"' not in body:
            return self._send(200, self._page(""), "text/html")
        inner = {"patched": "<h3>One or more of the files are larger than allowed or the wrong type.</h3>",
                 "captcha": "<h3>Captcha failed, are you a robot?</h3>"}.get(MODE, "<p>Thank you for your message.</p>")
        msg = '<div class="cbforms-form-submit-msg cbforms-confirmation-msg">%s</div>' % inner
        self._send(200, self._page(msg), "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
