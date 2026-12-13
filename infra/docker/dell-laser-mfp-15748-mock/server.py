#!/usr/bin/env python3
"""Dell Laser MFP 2335dn password disclosure mock (CVE-2018-15748).

DELL15748_MODE:
  vuln     /default.html carries var ldapPassword / var smtpPassword assignments
  patched  same page without the password variables
  other    a different printer model with the password variables (must not match)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DELL15748_MODE", "patched")


def page():
    model = "Dell Laser MFP 1815dn" if MODE == "other" else "Dell Laser MFP 2335dn"
    js = ""
    if MODE in ("vuln", "other"):
        js = 'var ldapPassword = "S3cretLdap";\nvar smtpPassword = "S3cretSmtp";\n'
    return ("<html><head><title>%s</title><script>\n%s</script></head>"
            "<body>%s</body></html>" % (model, js, model))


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

    def do_GET(self):
        if self.path == "/default.html":
            self._send(200, page())
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
