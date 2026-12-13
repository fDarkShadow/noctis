#!/usr/bin/env python3
"""PineApp Mail-SeCure test_li_connection.php command injection mock.

PINEAPP_MODE:
  vuln     iptest=127.0.0.1;echo NOCTIS$((a+b))Z prints the shell result in the page
  patched  iptest is validated, the page shows a plain error
  echo     honeypot: PineApp page that reflects the decoded query string
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PINEAPP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/":
            return self._send(200, "<html><title>PineApp Mail-SeCure</title></html>")
        if parts.path != "/admin/test_li_connection.php":
            return self._send(404, "<html>Not Found</html>")
        ip = parse_qs(parts.query).get("iptest", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html>PineApp %s</html>" % unquote(parts.query))
        m = re.fullmatch(r"127\.0\.0\.1;echo NOCTIS\$\(\((\d+)\+(\d+)\)\)Z", ip)
        out = ""
        if MODE == "vuln" and m:
            out = "NOCTIS%dZ\n" % (int(m.group(1)) + int(m.group(2)))
        self._send(200, "<html><pre>PING 127.0.0.1 ...\n%s</pre></html>" % out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
