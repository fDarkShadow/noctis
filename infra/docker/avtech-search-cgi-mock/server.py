#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("AVTECH_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/nobody/Search.cgi":
            return self._send(404, "Not Found", "text/plain")
        q = parse_qs(url.query)
        if q.get("action") != ["cgi_query"]:
            return self._send(200, "0\nOK\n", "text/plain")
        user = q.get("username", [""])[0]
        m = re.search(r";echo noctis\$\(\((\d+)\*(\d+)\)\)>\$\(ps\|grep Search\.cgi", user)
        # "echo": the fixed firmware passes the value to wget as data and returns what the
        # queried server answered, here an error page naming the account.
        if VULN and m:
            return self._send(200, "0\nOK\nnoctis%d\n" % (int(m[1]) * int(m[2])), "text/plain")
        self._send(200, "0\nOK\n401 Unauthorized: %s\n" % user, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
