#!/usr/bin/env python3
"""WordPress plugins of lot 6107 (CVE-2025-24535, 24536, 24541, 24544, 24545).

MOCK_APP   skt, thrivedesk, dkwl, wallets or bsk
MOCK_MODE  vuln (default), patched (fixed release, values stripped), absent (plugin not installed),
           echo (catch-all that prints the query without any product marker),
           nopage (skt only: vulnerable release, no page holds the donation form)
MOCK_PREFIX optional directory WordPress lives under
MOCK_TITLE  optional readme title (BSK releases up to 1.4 carry the former plugin name)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APPS = {
    "skt": ('skt-donation', 'SKT Donation - Charity and Fundraising Plugin', '1.9', '2.0'),
    "thrivedesk": ('thrivedesk', 'WordPress Helpdesk & Live Chat Plugin Powered by AI - ThriveDesk', '2.0.6', '2.0.7'),
    "dkwl": ('dk-white-label', 'DK White Label', '1.0', '1.2'),
    "wallets": ('wallets', 'Bitcoin and Altcoin Wallets', '6.3.1', '6.3.2'),
    "bsk": ('bsk-gravity-forms-custom-validation', 'BSK Forms Validation', '1.7', '1.8'),
}
APP = os.environ.get("MOCK_APP", "skt")
MODE = os.environ.get("MOCK_MODE", "vuln")
PREFIX = os.environ.get("MOCK_PREFIX", "")
SLUG, TITLE, VULN, FIXED = APPS[APP]
TITLE = os.environ.get("MOCK_TITLE", TITLE)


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
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "echo":
            return self._send(200, "<html>" + " ".join(query.values()) + "</html>")
        if MODE == "absent" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            version = FIXED if MODE == "patched" else VULN
            return self._send(200, f"=== {TITLE} ===\nContributors: noctis\nStable tag: {version}\n", "text/plain")
        if APP == "skt" and path == "/":
            return self.wordpress(query)
        return self._send(404, "Not found", "text/plain")

    def wordpress(self, query):
        if query.get("rest_route") == "/wp/v2/pages":
            host = self.headers.get("Host", "localhost")
            links = [] if MODE == "nopage" else [{"link": f"http://{host}{PREFIX}/?page_id=5"}]
            return self._send(200, json.dumps(links).replace("/", "\\/"), "application/json")
        if query.get("page_id") != "5" or MODE == "nopage":
            return self._send(200, "<html><body>Home</body></html>")
        notice = query.get("payment_success", "")
        if MODE == "patched":
            notice = re.sub(r"<[^>]*>", "", notice)
        self._send(200, f'<html><body><div class="skt_donation-plugin-container">\n{notice}\n</div></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
