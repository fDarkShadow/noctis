#!/usr/bin/env python3
"""WordPress with the Sendmachine plugin (CVE-2026-6235).

SENDMACHINE_MODE:    vuln (1.0.20) | patched (2.0.5)
SENDMACHINE_VARIANT: noposts (preview comes back empty) | other (a site without the plugin)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("SENDMACHINE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SENDMACHINE_VARIANT", "")
PREVIEW = ("<html><head></head><body><table><tr><td><div id='sm_nl_header' ><h1>blog</h1></div>"
           "<div id='sm_nl_body'></div></td></tr></table></body></html>")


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
        if VARIANT == "other":
            self._send(200, "<html><title>Blog</title><body>Welcome</body></html>")
        elif self.path == "/wp-content/plugins/sendmachine/readme.txt":
            version = "1.0.20" if VULN else "2.0.5"
            self._send(200, f"=== Sendmachine for WordPress ===\nStable tag: {version}\n", "text/plain")
        elif self.path == "/wp-admin/admin-post.php?sm_admin_wp_request=1&sm_action=preview_raw_template":
            if VULN:
                self._send(200, "" if VARIANT == "noposts" else PREVIEW)
            else:
                self._send(500, "<p>You don&#039;t have permission to do this.</p>")
        else:
            self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
