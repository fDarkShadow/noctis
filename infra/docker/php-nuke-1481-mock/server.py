#!/usr/bin/env python3
"""PHP-Nuke 8.0 Feedback mock — CVE-2011-1481 (sender_name reflected XSS).

PHPNUKE_MODE:
  vuln     modules.php?name=Feedback echoes sender_name unencoded.
  patched  same page, sender_name HTML-encoded.
  other    not PHP-Nuke: the page has no Feedback form fields.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PHPNUKE_MODE", "patched")
DIRS = ("", "/nuke", "/phpnuke", "/html")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, name):
        if MODE == "other":
            return self._send(200, "<html><body>Contact us by phone</body></html>")
        shown = name if MODE == "vuln" else html.escape(name)
        return self._send(200, "<html><head><title>My Site: Feedback</title></head><body>"
                               "<form action=\"modules.php?name=Feedback\" method=\"post\">"
                               "Your name: <input type=\"text\" name=\"sender_name\" value=\"%s\">"
                               "Your email: <input type=\"text\" name=\"sender_email\">"
                               "<textarea name=\"message\"></textarea>"
                               "<input type=\"submit\" value=\"Send\"></form></body></html>" % shown)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in [d + "/modules.php" for d in DIRS] or parse_qs(u.query).get("name") != ["Feedback"]:
            return self._send(404, "Not found")
        self._page("")

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path not in [d + "/modules.php" for d in DIRS] or parse_qs(u.query).get("name") != ["Feedback"]:
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True)
        self._page(form.get("sender_name", [""])[0])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
