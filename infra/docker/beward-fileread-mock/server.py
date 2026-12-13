#!/usr/bin/env python3
"""Mock for the Beward IP camera operator fileread CGI file disclosure.

Embedded Boa web server. /cgi-bin/operator/servetest and /cgi-bin/operator/fileread
need HTTP Basic auth (BEWARD_CREDS, default admin:admin).

BEWARD_MODE
  vuln     : fileread?READ.filePath=<path> returns the file for the exact path /etc/passwd.
  patched  : fileread refuses any path outside /var/www (403).
  blanket  : fileread returns the passwd content for every path.
  honeypot : fileread returns passwd content for any path ending in passwd.
  nodefault: like vuln, but the default account is not accepted (401).
Every other path answers 404.
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("BEWARD_MODE", "patched")
CREDS = os.environ.get("BEWARD_CREDS", "admin:admin")
if MODE == "nodefault":
    CREDS = "admin:not-the-default"
AUTH = "Basic " + base64.b64encode(CREDS.encode()).decode()
PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _raw(self, code, reason, extra_head, body, ct="text/plain"):
        head = "HTTP/1.1 %d %s\r\nServer: Boa/0.94.14rc21\r\nConnection: close\r\n" % (code, reason)
        self.wfile.write((head + extra_head + "Content-type: %s\r\n\r\n" % ct + body).encode())
        self.close_connection = True

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path not in ("/cgi-bin/operator/servetest", "/cgi-bin/operator/fileread"):
            self._raw(404, "Not Found", "", "<HTML><BODY><H1>404 Not Found</H1></BODY></HTML>", "text/html")
            return
        if self.headers.get("Authorization", "") != AUTH:
            self._raw(401, "Unauthorized", 'WWW-Authenticate: Basic realm="IP Camera"\r\n',
                      "<HTML><BODY><H1>401 Unauthorized</H1></BODY></HTML>", "text/html")
            return
        if path.endswith("servetest"):
            self._raw(200, "OK", "", "")
            return
        target = unquote(query.split("READ.filePath=", 1)[1]) if "READ.filePath=" in query else ""
        if MODE in ("vuln", "nodefault") and target == "/etc/passwd":
            self._raw(200, "OK", "", PASSWD)
        elif MODE == "blanket":
            self._raw(200, "OK", "", PASSWD)
        elif MODE == "honeypot" and target.endswith("passwd"):
            self._raw(200, "OK", "", PASSWD)
        elif MODE == "patched":
            self._raw(403, "Forbidden", "", "forbidden")
        else:
            self._raw(404, "Not Found", "", "no such file")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
