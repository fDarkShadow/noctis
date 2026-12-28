#!/usr/bin/env python3
"""WordPress + Doliconnect account page mock (CVE-2025-53574).

DOLICONNECT_MODE=vuln prints redirect_to raw (quotes backslashed, as WordPress does with request data); patched strips tags.
DOLICONNECT_VARIANT: "" plain permalinks, "pretty", "subdir" (/blog), "nolink" (no account page link, readme only),
"reflector" (another page echoes the input, no Doliconnect form),
"throttled" (the account page answers once, then 429). DOLICONNECT_README is the announced version ("" = none).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("DOLICONNECT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DOLICONNECT_VARIANT", "")
README = os.environ.get("DOLICONNECT_README", "9.3.2" if VULN_MODE else "9.4.2")
BASE = "/blog" if VARIANT == "subdir" else ""
SERVED = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        account = "/mon-compte/" if VARIANT == "pretty" else "/"
        if url.path == BASE + "/wp-content/plugins/doliconnect/readme.txt" and README:
            self._send(200, "=== Doliconnect ===\nContributors: x\nStable tag: %s\n" % README, "text/plain")
        elif url.path == BASE + "/wp-login.php" and VARIANT != "nolink":
            link = BASE + account + ("?action=fpw" if VARIANT == "pretty" else "?page_id=4&#038;action=fpw")
            self._send(200, '<a class="wp-login-lost-password" href="http://%s%s">Lost your password?</a>'
                       % (self.headers.get("Host", "localhost"), link))
        elif url.path == BASE + account and VARIANT == "throttled" and SERVED:
            self._send(429, "Too many requests", "text/plain")
        elif url.path == BASE + account and VARIANT != "nolink":
            SERVED.append(1)
            value = query.get("redirect_to", [""])[0]
            if VULN_MODE:
                value = value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            else:
                value = re.sub(r"<[^>]*>", "", value)
            form_id = "searchform" if VARIANT == "reflector" else "doliconnect-loginform"
            self._send(200, "<html><body><form class='was-validated' id='%s' method='post'>"
                       '<input type="hidden" value="%s" name="redirect_to"></form></body></html>' % (form_id, value))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
