#!/usr/bin/env python3
"""SendPress Newsletters mock (CVE-2026-92988). SENDPRESS_MODE: vuln (1.26.1.20, the confirm view runs the
injected SLEEP for existing subscribers), patched (hypothetical 1.26.2, the number is cast), other (no plugin).
SENDPRESS_SUBSCRIBERS: comma separated subscriber numbers (default "1"; empty = none).
SENDPRESS_PAGE=custom: the confirmation redirects to a custom page.
SENDPRESS_SLOW=1: every answer of the view is slow (not a proof)."""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SENDPRESS_MODE", "patched")
VULN = MODE == "vuln"
SUBSCRIBERS = os.environ.get("SENDPRESS_SUBSCRIBERS", "1").split(",")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # CVE-2026-93855: the page holding the plugin form, and the form post.
    def _form_page(self, url):
        query = parse_qs(url.query)
        if MODE == "other" or os.environ.get("SENDPRESS_FORM", "1") != "1":
            return False
        if query.get("rest_route") == ["/wp/v2/pages"]:
            self._send(200, json.dumps([{"link": "http://blog.example/?page_id=4"}, {"link": "http://blog.example/?page_id=6"}], separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif query.get("page_id") == ["4"]:
            self._send(200, '<div class="sendpress-content">Sign up</div>')
        elif query.get("page_id") == ["6"]:
            self._send(200, '<div class="sendpress-content"><form action="" method="post">'
                       '<input type="hidden" id="_wpnonce" name="_wpnonce" value="0123456789" />'
                       '<input type="hidden" name="subscriberid" id="subscriberid" value="0" />'
                       '<input type="radio" name="subscribe_5" value="2"></form></div>')
        else:
            return False
        return True

    def do_POST(self):
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        sleep = re.search(r"SLEEP\((\d)\)", body.get("subscriberid", [""])[0])
        if os.environ.get("SENDPRESS_SLOW") == "1":
            time.sleep(7)
        elif VULN and sleep and body.get("_wpnonce") == ["0123456789"]:
            time.sleep(int(sleep.group(1)))
        self._send(200, '<div class="sendpress-content">Saved!</div>')

    def do_GET(self):
        url = urlsplit(self.path)
        if self._form_page(url):
            return
        code = parse_qs(url.query).get("sendpress", [""])[0]
        if MODE == "other":
            self._send(200, "<html><title>Blog</title><body>Welcome</body></html>")
        elif url.path == "/wp-content/plugins/sendpress/readme.txt":
            tag = "1.26.1.20" if VULN else "1.26.2"
            self._send(200, "=== SendPress Newsletters ===\nStable tag: %s\n" % tag, "text/plain")
        elif code:
            try:
                ident = str(json.loads(base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)))["id"])
            except (ValueError, KeyError, TypeError):
                ident = ""
            sleep = re.search(r"SLEEP\((\d)\)", ident)
            number = re.match(r"\d+", ident)
            if os.environ.get("SENDPRESS_SLOW") == "1":
                time.sleep(7)
            elif VULN and sleep and number and number.group(0) in SUBSCRIBERS:
                time.sleep(int(sleep.group(1)))
            if os.environ.get("SENDPRESS_PAGE") == "custom":
                self.send_response(302)
                self.send_header("Location", "/thank-you/")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            self._send(200, "<!DOCTYPE html><html><head><link rel='stylesheet' id='sendpress_bootstrap_css-css'"
                       " href='/wp-content/plugins/sendpress/css/public.css'></head><body></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
