#!/usr/bin/env python3
"""microASP Portal+ CMS mock for CVE-2019-25366 (error text as MariaDB 10.6 returns it).

MICROASP_MODE: vuln, patched (value escaped), echo (prints the parameter back without running it).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MICROASP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/pagina.phtml":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("explode_tree", [""])[0]
        sum_ = re.search(r"(\d+)\*(\d+)", value)
        if MODE == "vuln" and "'" in value and "extractvalue" in value and sum_:
            result = int(sum_[1]) * int(sum_[2])
            return self._send(500, "<b>Warning</b>: XPATH syntax error: '~%d~'" % result)
        if MODE == "echo":
            return self._send(200, "<html>XPATH syntax error: %s</html>" % html.escape(value))
        self._send(200, "<html><title>Portal+</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
