#!/usr/bin/env python3
"""WordPress page holding the Affiliate Platform commissions form (CVE-2024-49645)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("SMDP_MODE", "patched") == "vuln"


def form(start):
    # WordPress slashes POST data; the plugin prints it unescaped, a fixed one escapes it.
    value = start.replace('"', '\\"') if VULN else html.escape(start)
    return (' <br><h2>Refferal Commissions</h2><br>\n<form method="post" action="">\n'
            '<input type="text" id="start_date" name="start_date" value="' + value + '">\n</form>\n')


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
        if self.path.startswith("/?rest_route=/wp/v2/pages"):
            link = "http://" + self.headers.get("Host", "localhost") + "/?page_id=4"
            doc = json.dumps([{"link": link, "content": {"rendered": form("2000-01-01")}}],
                             separators=(",", ":")).replace("/", "\\/")
            self._send(200, doc, "application/json")
        elif self.path == "/?page_id=4":
            self._send(200, "<html><body>" + form("2000-01-01") + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path == "/?page_id=4":
            start = parse_qs(data).get("start_date", ["2000-01-01"])[0]
            self._send(200, "<html><body>" + form(start) + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
