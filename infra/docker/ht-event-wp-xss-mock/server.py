#!/usr/bin/env python3
"""WordPress mock for the HT Event reflected XSS feed (CVE-2025-24624).

W_MODE     vuln (1.4.5) or patched (1.4.7)
W_PREFIX   directory WordPress lives under (default "")
W_VARIANT  "" default; "noreadme" readme.txt is blocked; "nopage" no page carries the registration form;
           "echo" the readme answers, every other request is sent back unescaped; "other" the readme is
           another plugin's and no page carries the form
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("W_MODE", "patched") == "vuln"
PREFIX = os.environ.get("W_PREFIX", "")
VARIANT = os.environ.get("W_VARIANT", "")
README = "/wp-content/plugins/ht-event/readme.txt"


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

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path[len(PREFIX):] if url.path.startswith(PREFIX + "/") else None
        if path == README and VARIANT != "noreadme":
            title = "Another Plugin" if VARIANT == "other" else "HT Event - WordPress Event Manager Plugin"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, "1.4.5" if VULN else "1.4.7"), "text/plain")
        if VARIANT == "echo":
            return self._send(200, "<html><body>You asked for " + unquote(self.path) + "</body></html>")
        if path != "/":
            return self._send(404, "Not found")
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if query.get("rest_route") == "/wp/v2/pages":
            host = self.headers.get("Host", "localhost")
            link = "http:\\/\\/%s%s\\/?page_id=8" % (host, PREFIX.replace("/", "\\/"))
            return self._send(200, '[{"link":"%s"}]' % link, "application/json")
        if query.get("page_id") != "8" or VARIANT in ("nopage", "other"):
            return self._send(200, "<html><body><p>Welcome</p></body></html>")
        bio = query.get("reg_bio", "")
        # 1.4.5 prints the value raw (with the slashes WordPress adds); 1.4.7 strips tags and escapes it.
        bio = bio.replace('"', '\\"') if VULN else html.escape(re.sub(r"<[^>]*>", "", bio))
        self._send(200, '<html><body><div class="htevent-register-form"><form method="post">'
                        '<textarea name="reg_bio" placeholder="Biographical Info">%s</textarea>'
                        "</form></div></body></html>" % bio)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
