#!/usr/bin/env python3
"""WordPress theme search-term XSS mock (CVE-2011-3850 and related).

WPTHEME_MODE: vuln (the s parameter is printed unencoded in the search form, both as markup and in
the onfocus value) | patched (HTML-encoded) | echo (honeypot: every path prints every query value
unencoded, no WordPress page)
WPTHEME_BASE: WordPress base path, default "" (web root)
WPTHEME_VARIANT: "script" (default, markup reflected) | "value" (only the onfocus/onblur value is
unencoded)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPTHEME_MODE", "patched")
BASE = os.environ.get("WPTHEME_BASE", "").rstrip("/")
VARIANT = os.environ.get("WPTHEME_VARIANT", "script")


def wp_esc(value):
    """Like WordPress esc_attr: valid numeric entities are kept, a bare & is encoded."""
    value = re.sub(r"&(?!#\d+;)", "&amp;", value)
    return value.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path.rstrip("/") != BASE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        s = params.get("s", "")
        if MODE == "vuln" and VARIANT == "script":
            field = s
            onfocus = html.escape(s)
        elif MODE == "vuln":
            field = html.escape(s)
            onfocus = wp_esc(s).replace("&quot;", '"')
        else:
            field = onfocus = html.escape(s)
        self._send(200, "<html><head><link rel=\"stylesheet\" href=\"/wp-content/themes/t/style.css\">"
                        "</head><body><form><input type=\"text\" name=\"s\" value=\"%s\" "
                        "onfocus=\"if (this.value == '%s') this.value='';\" "
                        "onblur=\"if (this.value == '') this.value='%s';\"></form></body></html>"
                        % (field, field, onfocus))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
