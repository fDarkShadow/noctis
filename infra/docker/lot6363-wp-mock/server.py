#!/usr/bin/env python3
"""WordPress plugin mock for lot 6363: one public readme and one plugin's reflecting request.

MOCK_MODE  "vuln" | "patched" | "echo" (another product reflecting what it is sent)
MOCK_APP   "awq" (CVE-2025-14313) | "rss" (CVE-2025-14375) | "hbl" (CVE-2025-14875) | "" (readme only)
WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
"""
import base64
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
APP = os.environ.get("MOCK_APP", "")
PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")


def decode(value):
    """PHP's lenient base64_decode: stray characters are dropped."""
    value = re.sub(r"[^A-Za-z0-9+/]", "", value)
    value = value[: len(value) - len(value) % 4] if len(value) % 4 == 1 else value
    return base64.b64decode(value + "=" * (-len(value) % 4)).decode("latin-1")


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

    def _page(self, content):
        self._send(200, '<html><body><div class="entry-content">%s</div></body></html>' % content)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._page(unquote(self.path))
        if PATH and url.path == PREFIX + PATH:
            return self._send(200, BODY, "text/plain; charset=UTF-8")
        if APP == "hbl" and url.path == PREFIX + "/" and url.query.startswith("cusdata="):
            fields = parse_qs(decode(url.query.replace("cusdata=", "")))
            message = fields.get("RESPONSE_MESSAGE", [""])[0]
            order = fields.get("ORDER_REF_NUMBER", [""])[0]
            if MODE == "patched":
                # sanitize_text_field drops the tag, so the page content stays
                message = re.sub(r"<[^>]*>", "", message).strip()
                if not message:
                    return self._page("<p>Welcome to the shop.</p>")
            return self._page('%s Your Order number is %s.<form action="/"><input type="submit" value="Return To Home" /></form>'
                              % (message, order))
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if MODE == "echo":
            return self._page(" ".join(form.values()) + " " + unquote(raw))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if APP == "awq" and form.get("action") == "taxo_ajax":
            # WordPress adds slashes to the posted value before the plugin reads it
            value = form.get("excl", "").replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            if MODE == "patched":
                value = html.escape(value)
            return self._send(200, '<tr style="background:#BEF781"><td><select id="taxo" name="awqsf[taxo][1][taxname]">'
                              '<option value="category" >category</option></select></td><td><input type="text" id="taxexculde" '
                              'name="awqsf[taxo][1][exc]" value="%s"/></td></tr>' % value)
        if APP == "rss" and form.get("action") == "wpra.render.display":
            if MODE == "patched":
                return self._send(403, "Nonce verification failed.")
            name = json.loads(form.get("data", "{}")).get("className", "")
            return self._send(200, '<div class="wpra-display align" data-display-id="0" hx-target="this" hx-swap="outerHTML">'
                              '    <div class="wp-rss-aggregator wpra-list-template %s">\n<ul class="rss-aggregator wpra-item-list">'
                              '<p>No feed items found.</p></ul></div> </div>' % name)
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
