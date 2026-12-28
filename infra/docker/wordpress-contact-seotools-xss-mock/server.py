#!/usr/bin/env python3
"""WordPress with Easy Contact (CVE-2025-30970) or SEO Tools Link Variance (CVE-2025-30984).
WPX_MODE vuln|patched (patched escapes the output; its readme announces a later release).
WPX_PRODUCT easy-contact|seo-tools. WPX_PREFIX: subdirectory. WPX_VARIANT: "noform" (no page uses the
shortcode) or "other" (unrelated site that echoes its input).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPX_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPX_PRODUCT", "easy-contact")
PREFIX = os.environ.get("WPX_PREFIX", "")
VARIANT = os.environ.get("WPX_VARIANT", "")
EASY = PRODUCT == "easy-contact"
PAGE = PREFIX + ("/write-to-us/" if EASY else "/tools/")
README = PREFIX + "/wp-content/plugins/%s/readme.txt" % ("easy-contact" if EASY else "seo-automatic-seo-tools")


def form(value):
    if not VULN:
        value = html.escape(value)
    if EASY:
        return ('<form class="contact-form" method="post"><input id="ec_email" name="ec_email" '
                'class="text required error" type="text" value="%s" size="30" />'
                '<input type="hidden" name="ec_stage" value="process" /></form>' % value)
    return ('<form method="POST" action="" name="linkvariance"><input type="hidden" name="run" value="yes" />'
            '<textarea rows="23" id="input1" name="input1" cols="24">%s</textarea></form>' % value)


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

    def _handle(self, posted):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "other":
            echoed = posted.get("ec_email", query.get("input1", [""]))[0]
            self._send(200, "<html><body>Search: %s</body></html>" % echoed)
        elif url.path == PREFIX + "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if VARIANT != "noform":
                pages.append({"link": "http://wp.example" + PAGE, "content": {"rendered": form("")}})
            self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif url.path == PAGE and VARIANT != "noform":
            if EASY:
                sent = posted if "ec_stage" in posted and "ec_orig_referer" in posted else {}
                self._send(200, form(sent.get("ec_email", [""])[0]))
            else:
                sent = query if query.get("run") == ["yes"] else {}
                self._send(200, form(sent.get("input1", [""])[0]))
        elif url.path == README:
            name = "Easy Contact" if EASY else "SEO Tools"
            version = ("0.1.2" if EASY else "4.0.7") if VULN else ("0.1.3" if EASY else "4.0.8")
            self._send(200, "=== %s ===\nSTABLE TAG: %s\n" % (name, version), "text/plain")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
