#!/usr/bin/env python3
"""Online Pizza Delivery System search.php mock (CVE-2024-57326). OPD_MODE: vuln, patched, or other (a different application with the same echo)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/OnlinePizzaDelivery/search.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query).get("search", [""])[0]
        if MODE == "patched":
            q = html.escape(q)
        action = "/shop/search.php" if MODE == "other" else "/OnlinePizzaDelivery/search.php"
        self._send(200, '<nav><form method="get" action="%s"><input name="search"></form></nav>'
                        '<h2 class="py-2">Search Result for <em>"%s"</em> :</h2>' % (action, q))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
