#!/usr/bin/env python3
"""4psa VoipNow help/index.php screen local file inclusion mock (no CVE).

VOIPNOW_MODE
  vuln     screen=<traversal>/etc/voipnow/voipnow.conf prints the configuration, other files give a blank page
  patched  the screen parameter is filtered, no inclusion
  blanket  honeypot: every /help/index.php request prints the configuration
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VOIPNOW_MODE", "patched")
CONF = ("# VoipNow configuration\nVOIPNOWCALLAPID_RC_D=/etc/rc.d\nVOIPNOW_ROOT_D=/usr/local/voipnow\n"
        "# Database location\nDB_HOST=localhost\nDB_PASSWD=mock-not-a-secret\n")


class Handler(BaseHTTPRequestHandler):
    server_version = "voipnow"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "VOIPNOW=mocksession; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/":
            return self._send(200, "<html><body>VoipNow login</body></html>", cookie=True)
        if u.path != "/help/index.php":
            return self._send(404, "Not found")
        screen = (parse_qs(u.query, keep_blank_values=True).get("screen") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and screen.endswith("etc/voipnow/voipnow.conf")):
            return self._send(200, "<pre>" + CONF + "</pre>")
        self._send(200, "<html><body>Help</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
