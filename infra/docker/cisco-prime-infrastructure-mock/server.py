#!/usr/bin/env python3
"""Cisco Prime Infrastructure REST API mock — CVE-2016-1289 (cisco-sa-20160629-piauthbypass).

CISCO_PI_MODE:
  vuln    — /webacs/api/v1/...?_docs skips authentication; with the
            X-HTTP-Method-Override header the operation itself runs.
  patched — ?_docs only ever renders the documentation page; the API needs a login.
  open    — the API answers without any authentication (no bypass needed).
CISCO_PI_FORMAT: xml (default) or json — rendering of the operation result.
"""
import json
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CISCO_PI_MODE", "patched")
FMT = os.environ.get("CISCO_PI_FORMAT", "xml")
VERSION = "3.0.0.0.78"
API = "/webacs/api/v1/op/info/version"

# The documentation page shows a sample response — unescaped here on purpose,
# so a check keying on "<versionInfoDTO>" alone would false-positive on it.
DOCS = (
    "<html><head><title>Cisco Prime Infrastructure API - info/version</title></head>"
    "<body><h1>GET op/info/version</h1><p>Returns the product version.</p>"
    "<h2>Sample response</h2><pre>"
    "<mgmtResponse responseType=\"operation\"><versionInfoDTO><result>3.0.0.0.78</result>"
    "</versionInfoDTO></mgmtResponse></pre></body></html>"
)


def result_body(host):
    if FMT == "json":
        return "application/json", json.dumps({"mgmtResponse": {
            "@requestUrl": "https://%s%s" % (host, API),
            "@responseType": "operation",
            "@rootUrl": "https://%s/webacs/api/v1/op" % host,
            "versionInfoDTO": [{"result": VERSION}]}})
    return "application/xml", (
        '<?xml version="1.0" ?>\n'
        '<mgmtResponse responseType="operation" requestUrl="https://%s%s" '
        'rootUrl="https://%s/webacs/api/v1/op">\n'
        '  <versionInfoDTO>\n    <result>%s</result>\n  </versionInfoDTO>\n'
        '</mgmtResponse>\n' % (host, API, host, VERSION))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        host = self.headers.get("Host", "localhost")
        override = self.headers.get("X-HTTP-Method-Override", "").strip().lower()
        if u.path == API:
            if MODE == "open":
                ct, body = result_body(host)
                return self._send(200, body, ct)
            if "_docs" in q:
                if MODE == "vuln" and override == "get":
                    ct, body = result_body(host)
                    return self._send(200, body, ct)
                return self._send(200, DOCS, "text/html;charset=UTF-8")
            return self._send(401, "<html><body>HTTP Status 401 - Unauthorized</body></html>",
                              "text/html", {"WWW-Authenticate": 'Basic realm="Cisco Prime Infrastructure"'})
        if u.path in ("/", "/webacs/", "/webacs/welcomeAction.do"):
            return self._send(200, "<html><head><title>Cisco Prime Infrastructure</title></head>"
                                   "<body>Login</body></html>", "text/html")
        self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
