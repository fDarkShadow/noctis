#!/usr/bin/env python3
"""WordPress + Frontend Admin mock (CVE-2024-3729): readme.txt, a front page and a page with a public form.

FEA_MODE:
  vuln        3.19.4, PHP without openssl: _acf_form is base64 of the JSON
  openssl     3.19.4 with openssl: _acf_form is ciphertext
  patched     3.19.5
  noform      3.19.4, no public form
  noplugin    no plugin readme, a page with a base64 _acf_form
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FEA_MODE", "patched")
FORM = json.dumps(json.dumps({"id": "form_abc123", "ID": 4, "save_to_post": "new_post"})).encode()
if MODE == "openssl":
    VALUE = base64.b64encode(base64.b64encode(os.urandom(64)) + b"::" + os.urandom(16)).decode()
else:
    VALUE = base64.b64encode(FORM).decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/acf-frontend-form-element/readme.txt" and MODE != "noplugin":
            version = "3.19.5" if MODE == "patched" else "3.19.4"
            return self._send(200, "=== ACF Frontend Admin by DynamiApps ===\nStable tag: %s\n" % version,
                              "text/plain")
        if path == "/":
            link = "" if MODE == "noform" else '<a href="/contact/">Contact</a>'
            return self._send(200, "<html><body><a href=\"/about/\">About</a>%s</body></html>" % link)
        if path == "/about/":
            return self._send(200, "<html><body>About</body></html>")
        if path == "/contact/" and MODE != "noform":
            return self._send(200, '<html><body><form class="frontend-form"><div class="acf-form-data acf-hidden">'
                              '<input type="hidden" name="_acf_screen" value="fea_form"/>'
                              '<input type="hidden" name="_acf_form" value="%s"/></div></form></body></html>' % VALUE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
