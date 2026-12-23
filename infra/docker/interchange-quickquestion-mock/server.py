#!/usr/bin/env python3
"""Interchange admin quick_question page (CVE-2026-75031).

INTERCHANGE_MODE:
  vuln     no login; the "no" parameter is returned by [calc] and parsed again, so a [calc]a*b[/calc] runs
  patched  the page is wrapped in [if-mm super]: an anonymous request gets an empty page
  echo     another server that prints the parameter back verbatim (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("INTERCHANGE_MODE", "patched")
PAGE = "<html>\n<head>\n<title>Quick question</title>\n<body>\n%s\n</body>\n</html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/strap/admin/quick_question":
            return self._send(404, "Not found")
        no = parse_qs(url.query).get("no", ["No"])[0]
        if MODE == "vuln":
            no = re.sub(r"\[calc\](\d+)\*(\d+)\[/calc\]", lambda m: str(int(m[1]) * int(m[2])), no)
            return self._send(200, PAGE % no)
        if MODE == "echo":
            return self._send(200, PAGE % no)
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
