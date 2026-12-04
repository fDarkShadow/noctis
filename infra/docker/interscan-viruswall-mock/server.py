#!/usr/bin/env python3
"""InterScan VirusWall management CGI mock — CVE-2001-0432.

INTERSCAN_MODE:
  vuln      FtpSave.dll answers the save confirmation without authentication
  patched   the management CGIs require HTTP Basic auth (401)
  catchall  every URL returns a page containing the save text (control must stop the feed)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("INTERSCAN_MODE", "patched")
SAVED = ("<html><head><title>InterScan VirusWall</title></head><body>"
         "<h3>FTP Scan Configuration</h3><p>These settings have been saved.</p>"
         "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, SAVED)
        elif path.lower() == "/interscan/cgi-bin/ftpsave.dll":
            if MODE == "vuln":
                self._send(200, SAVED)
            else:
                self._send(401, "<html><body>Authorization required</body></html>",
                           extra={"WWW-Authenticate": 'Basic realm="InterScan VirusWall"'})
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
