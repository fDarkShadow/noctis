#!/usr/bin/env python3
"""CWMail.exe mock (CVE-2002-0273).

CWMAIL_MODE:
  vuln       /cgi-bin/cwmail.exe prints "CWMail 2.5.1" (only that exact path)
  patched    /cgi-bin/cwmail.exe prints "CWMail 3.1.0" (fixed release)
  absent     no cwmail.exe (404)
  blanket    honeypot: every path answers with the vulnerable banner
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CWMAIL_MODE", "patched")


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
        path = self.path.partition("?")[0]
        if MODE == "blanket":
            return self._send(200, "<html><b>CWMail 2.5.1</b></html>")
        if MODE == "absent" or path != "/cgi-bin/cwmail.exe":
            return self._send(404, "<html>Not Found</html>")
        ver = "2.5.1" if MODE == "vuln" else "3.1.0"
        self._send(200, "<html><b>CWMail %s</b> - Web Mail</html>" % ver)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
