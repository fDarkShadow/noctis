#!/usr/bin/env python3
"""WordPress front with the Wptobe-signinup sign-in form, its readme and the public page search.

WPTOBE_MODE=vuln writes the posted user name into the value attribute as the plugin does (WordPress
slashes the quote, nothing escapes it); patched escapes it. WPTOBE_VARIANT selects other sites:
"version" (no sign-in page, readme only), "email" (sign-in form without a user name field),
"other" (another product's form and readme), "fixed" (readme announcing a later release).
WPTOBE_BASE installs WordPress in a subfolder.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPTOBE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPTOBE_VARIANT", "")
BASE = os.environ.get("WPTOBE_BASE", "")
README = "/wp-content/plugins/wptobe-signinup/readme.txt"


def form(posted):
    value = posted.replace("\\", "\\\\").replace('"', '\\"')
    if not VULN:
        value = html.escape(posted)
    name = "sin_email" if VARIANT == "email" else "sin_username"
    return ('<form action="http://wp.example/sign-in/" method="POST">'
            '<div class="wtbfe-signin-container">'
            f'<input type="text" name="{name}" class="sin-input" id="" value="{value}" placeholder="" required>'
            '</div></form>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, posted):
        url = urlsplit(self.path)
        if not url.path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        url = url._replace(path=url.path[len(BASE):])
        query = parse_qs(url.query)
        if url.path == README:
            title = "Another Plugin" if VARIANT == "other" else "Wptobe-signinup"
            tag = "1.2.0" if VARIANT == "fixed" or (not VULN and VARIANT == "version") else "1.1.2"
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {tag}\n", "text/plain")
        has_form = VARIANT not in ("version", "other", "fixed")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            if not has_form:
                return self._send(200, "[]", "application/json")
            # The shortcode prints into the reply, ahead of the JSON.
            link = "http://wp.example" + BASE + "/sign-in/"
            return self._send(200, form("") + '[{"link":"' + link.replace("/", "\\/") + '"}]', "application/json")
        if url.path == "/sign-in/" and has_form:
            return self._send(200, "<html><body>" + form(posted) + "</body></html>")
        if url.path == "/" and not url.query:
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._page("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if "form_wtb_signin_submit" in fields:
            return self._send(500, "the probe must not submit the form")
        self._page(fields.get("sin_username", [""])[0])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
