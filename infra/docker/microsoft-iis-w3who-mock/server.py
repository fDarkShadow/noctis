#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — W3Who ISAPI extension (CVE-2004-1133 / CVE-2004-1134).

W3WHO_MODE:
  vuln     /scripts/w3who.dll dumps the access token and the environment; an
           invalid parameter gets the DLL's HTTP 500 "Error" page, which echoes
           the parameter unescaped (the CVE-2004-1133 reflected XSS).
  noecho   w3who.dll present, but "<" and ">" are stripped from the echoed
           parameter (e.g. a request filter in front of IIS) — exercises the
           exposed-only finding.
  patched  w3who.dll removed: the plain IIS 404 page, which reflects the
           requested URL (query included) unescaped, to prove the feed is
           gated on the access-token page and not on a mere reflection.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("W3WHO_MODE", "patched")

TOKEN_PAGE = (
    "<html><head><title>W3Who</title></head><body>\r\n"
    "<h2>Access Token</h2>\r\n"
    "<table border=1><tr><td>User Name</td><td>WEB01\\IUSR_WEB01</td></tr>\r\n"
    "<tr><td>SID</td><td>S-1-5-21-1004336348-1177238915-682003330-1003</td></tr></table>\r\n"
    "<h2>Groups</h2><table border=1><tr><td>Everyone</td><td>S-1-1-0</td></tr></table>\r\n"
    "<h2>Privileges</h2><table border=1><tr><td>SeChangeNotifyPrivilege</td></tr></table>\r\n"
    "<h2>Environment Variables</h2><table border=1>"
    "<tr><td>SERVER_SOFTWARE</td><td>Microsoft-IIS/5.0</td></tr></table>\r\n"
    "</body></html>\r\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE in ("vuln", "noecho") and path.lower() == "/scripts/w3who.dll":
            if not query:
                self._send(200, TOKEN_PAGE)
                return
            if MODE == "noecho":
                query = query.replace("<", "").replace(">", "")
            self._send(500, "<html><head><title>Error</title></head><body>"
                            "<h2>Error</h2><p>Invalid parameter: %s</p></body></html>" % query)
        elif path == "/":
            self._send(200, "<html><head><title>Under Construction</title></head><body>IIS</body></html>")
        else:
            self._send(404, "<html><head><title>The page cannot be found</title></head>"
                            "<body><h1>The page cannot be found</h1><p>%s</p>"
                            "<p>HTTP 404 - File not found<br>Internet Information Services</p></body></html>"
                            % self.path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
