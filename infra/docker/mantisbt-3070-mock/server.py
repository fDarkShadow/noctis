#!/usr/bin/env python3
"""MantisBT <= 1.2.x NuSOAP mock — CVE-2010-3070 (/api/soap/mantisconnect.php PATH_INFO XSS).

mantisconnect.php is a NuSOAP server; a GET shows the NuSOAP service page
("<title>NuSOAP: mantis</title>") whose WSDL link is built from PHP_SELF, so anything
after the script name (PATH_INFO) is printed into the page.

NUSOAP_MODE:
  vuln     PATH_INFO is printed raw.
  patched  PATH_INFO is HTML-encoded.
  none     page missing (404): not a Mantis install.
NUSOAP_DIR: install prefix (default "/" = web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("NUSOAP_MODE", "patched")
DIR = os.environ.get("NUSOAP_DIR", "/").rstrip("/")
SCRIPT = DIR + "/api/soap/mantisconnect.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.partition("?")[0])
        if MODE == "none" or not path.startswith(SCRIPT):
            return self._send(404, "Not found", "text/plain")
        info = path[len(SCRIPT):]
        if info and not info.startswith("/"):
            return self._send(404, "Not found", "text/plain")
        shown = html.escape(info) if MODE == "patched" else info
        self._send(200, "<html><head><title>NuSOAP: mantis</title></head><body>"
                        "<h1>mantis</h1><p>View the <a href=\"%s%s?wsdl\">WSDL</a> for the service."
                        "</p></body></html>" % (SCRIPT, shown))

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
