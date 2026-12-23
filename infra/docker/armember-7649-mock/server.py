#!/usr/bin/env python3
"""ARMember CVE-2026-7649 mock: public member directory and its paging action."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ARM_MODE", "patched") == "vuln"
# "1": vulnerable release on which the injection never delays (no data to sort), to exercise the version fallback.
BLIND = os.environ.get("ARM_BLIND", "") == "1"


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

    def _sleep(self, value):
        m = re.search(r"SLEEP\((\d+)\)", value)
        if VULN and not BLIND and m:
            time.sleep(min(int(m.group(1)), 10))

    def _form(self):
        return ('<form method="POST" class="arm_directory_form_container " data-temp="3" onsubmit="return false;" action="#">'
                '<input type="hidden" name="arm_wp_nonce" value=0a1b2c3d4e></form>')

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/armember-membership/readme.txt":
            tag = "4.0.60" if VULN else "4.0.61"
            title = "=== ARMember - Membership Plugin, Content Restriction, Member Levels, User Profile & User signup ==="
            return self._send(200, "%s\nStable tag: %s\n" % (title, tag), "text/plain")
        q = parse_qs(url.query)
        if q.get("rest_route") == ["/wp/v2/pages"]:
            # As WordPress encodes the rendered content.
            form = self._form().replace('"', '\\"').replace("/", "\\/")
            return self._send(200, '[{"content":{"rendered":"%s"}}]' % form, "application/json")
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        q = parse_qs(self.rfile.read(length).decode())
        if (self.path == "/wp-admin/admin-ajax.php" and q.get("action") == ["arm_directory_paging_action"]
                and q.get("id") == ["3"] and q.get("_wpnonce") == ["0a1b2c3d4e"]):
            self._sleep(q.get("orderby", [""])[0])
            return self._send(200, "")
        self._send(400, "0", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
