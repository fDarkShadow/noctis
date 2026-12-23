#!/usr/bin/env python3
"""WordPress with VidShop (CVE-2026-0702) and Frontend File Manager (CVE-2026-1280).

MODE: vuln | patched | blocked (affected release, requests refused) | catchall (another
server answering every AJAX action and video list the same way, no plugin).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
FIXED = MODE == "patched"

READMES = {
    "/wp-content/plugins/vidshop-for-woocommerce/readme.txt":
        "=== VidShop \u2013 Shoppable Videos for WooCommerce ===\nStable tag: %s\n" % ("1.1.5" if FIXED else "1.1.4"),
    "/wp-content/plugins/nmedia-user-file-uploader/readme.txt":
        "=== Frontend File Manager Plugin ===\nStable tag: %s\n" % ("23.6" if FIXED else "23.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE != "catchall" and url.path in READMES:
            return self._send(200, READMES[url.path], "text/plain")
        query = parse_qs(url.query)
        if query.get("rest_route") == ["/vsfw/v1/videos"]:
            if MODE == "blocked":
                return self._send(403, "Forbidden", "text/plain")
            fields = query.get("fields", [""])[0]
            rows = ""
            if MODE == "vuln":
                m = re.fullmatch(r"\* FROM \(SELECT (\d+)\*(\d+) AS id\) z -- ", fields)
                if m:
                    rows = '{"id":%d,"products":[],"total_views":0}' % (int(m[1]) * int(m[2]))
            if MODE == "catchall":
                rows = '{"id":1}'
            return self._send(200, '{"data":[%s],"pagination":{"total":0}}' % rows)
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self.do_GET()
        answer = '{"success":false,"data":"Recipient email not given."}'
        if MODE == "catchall":
            return self._send(200, answer)
        if MODE == "blocked":
            return self._send(403, "Forbidden", "text/plain")
        if MODE == "vuln" and form.get("action") == ["wpfm_send_file_in_email"]:
            return self._send(200, answer)
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
