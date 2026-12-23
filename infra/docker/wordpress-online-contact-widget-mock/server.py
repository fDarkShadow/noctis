#!/usr/bin/env python3
"""WordPress + Online Contact Widget mock: readme, REST post list and the FAQ action."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("OCW_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
HTML = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=HTML, extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html>Welcome</html>")
        if self.path == "/wp-content/plugins/online-contact-widget/readme.txt":
            # No fixed release exists: the "patched" mock models a later one
            version = "1.3.0" if VULN else "1.3.1"
            return self._send(200, f"=== Online Contact Widget ===\n\nStable tag: {version}\n", "text/plain")
        for kind, post_id in (("posts", 1), ("pages", 2)):
            if self.path == f"/?rest_route=/wp/v2/{kind}&_fields=id&per_page=1":
                empty = VARIANT == "no_post" or (VARIANT == "page_only" and kind == "posts")
                return self._send(200, "[]" if empty else '[{"id":%d}]' % post_id, JSON)
        base = "/wp-admin/admin-ajax.php?action=wb_ocw_api&op=faq&pid="
        if self.path.startswith(base):
            title = "Hello world!" if VULN and self.path[len(base):] in ("1", "2") else ""
            data = '<div class=\\"ocw-faq-title\\">%s<\\/div><div class=\\"ocw-faq-content\\"><\\/div>' % title
            return self._send(200, '{"code":0,"desc":"success","data":"%s"}' % data, "text/json;charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
