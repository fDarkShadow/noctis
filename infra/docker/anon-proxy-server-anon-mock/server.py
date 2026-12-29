#!/usr/bin/env python3
"""Anon Proxy Server anon.php access check form. APS_MODE: vuln, patched, magic (vulnerable with magic quotes),
other (another page echoing the value). APS_PREFIX: install directory."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("APS_MODE", "patched")
PREFIX = os.environ.get("APS_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path != PREFIX + "/anon.php" or "port" in query:
            self._send(404, "Not found")
            return
        value = query.get("proxyPort", "")
        if MODE == "patched":
            value = html.escape(value)
        elif MODE == "magic":
            value = value.replace("'", "\\'")
        title = "Port test" if MODE == "other" else "Check if your proxy is accessable..."
        self._send(200, "<table class='pps_table'><tr><th>%s</th></tr></table>\n<form method='get'>\n"
                        "Port: <input name='port' size='5' value='%s' />\n</form>\n" % (title, value))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
