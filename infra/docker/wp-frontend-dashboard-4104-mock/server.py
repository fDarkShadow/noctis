#!/usr/bin/env python3
"""Frontend Dashboard 2.2.x registration-handler mock. FD_MODE: vuln | patched | stale | noform | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FD_MODE", "patched")
NONCE = "0123456789"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/frontend-dashboard/readme.txt":
            name = "Another Plugin" if MODE == "other" else "Frontend Dashboard"
            tag = "2.2.7" if MODE == "patched" else "2.2.6"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, tag), "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            return self._send(200, '[{"link":"http:\\/\\/lab.invalid\\/members-area\\/"}]', "application/json")
        if url.path == "/members-area/" and MODE != "noform":
            return self._send(200, '<script>var frontend_dashboard = {"fed_login_form_post":"http:\\/\\/lab.invalid'
                                   '\\/wp-admin\\/admin-ajax.php?action=fed_login_form_post&fed_nonce=%s"};</script>' % NONCE)
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["fed_login_form_post"]:
            return self._send(404, "Not found")
        if query.get("fed_nonce") != [NONCE]:
            return self._send(200, '{"success":false,"data":{"message":"Invalid Request - 701"}}', "application/json")
        if form.get("submit") != ["register"]:
            return self._send(200, "0")
        code = ',"error_code":300' if MODE in ("patched", "stale") else ""
        self._send(200, '{"success":false,"data":{"user":["Password not match","Please enter User Name"]%s}}' % code,
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
