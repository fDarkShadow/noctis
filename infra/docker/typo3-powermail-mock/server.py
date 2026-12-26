#!/usr/bin/env python3
"""TYPO3 powermail mock (CVE-2024-45233). POWERMAIL_MODE: vuln, patched (rss action refused),
other (site without powermail)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("POWERMAIL_MODE", "patched")
LIST = ('<html><body><div class="frame frame-default frame-type-powermail_pi2">'
        '<div class="powermail_frontend list"><table><tr><td>entry</td></tr></table></div></div></body></html>')
RSS = ('<html><body><div class="frame frame-default frame-type-powermail_pi2"><?xml version="1.0" encoding="ISO-8859-1" ?>'
       '<?xml-stylesheet type="text/css" media="screen" href="http://feeds.feedburner.com/~d/styles/itemcontent.css"?>'
       '<rss xmlns:content="http://purl.org/rss/1.0/modules/content/" version="2.0"><channel><title>Powermail RSS Feed</title>'
       '<item><title>someone</title></item></channel></rss></div></body></html>')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/":
            return self._send(200, '<html><body><a href="/guestbook">Guestbook</a></body></html>')
        if self.path == "/guestbook" and MODE != "other":
            return self._send(200, LIST)
        self._send(404, "Not found")

    def do_POST(self):
        action = parse_qs(self._form()).get("tx_powermail_pi2[action]", [""])[0]
        if MODE != "other" and self.path == "/guestbook":
            if action == "rss" and MODE == "vuln":
                return self._send(200, RSS)
            return self._send(200, "<html><body>Oops, an error occurred!</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
