#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("MONOSCOPE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        sql = parse_qs(url.query).get("query_sql", [""])[0]
        if VARIANT == "echo":
            # Another product that reflects the request: never a finding.
            return self._send(200, json.dumps({"data_text": [[sql]]}))
        m = re.fullmatch(r"SELECT 'noctis'\|\|\((\d+)\*(\d+)\)::text", sql)
        if VULN and url.path == "/chart_data_shot" and m:
            value = "noctis%d" % (int(m[1]) * int(m[2]))
            return self._send(200, json.dumps(
                {"dataset": [], "data_text": [[value]], "rows_count": 1.0, "error": None},
                separators=(",", ":")))
        self._send(404, "<title>Not Found \u2014 Monoscope</title>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
