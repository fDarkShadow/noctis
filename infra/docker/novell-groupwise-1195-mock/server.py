#!/usr/bin/env python3
"""Mock for the Novell GroupWise 5.5/6.0 Servlet Gateway ServletManager default account.

Feed: tests/vulnerabilities/novell-groupwise/CVE-2001-1195.yaml

/servlet/ServletManager sits behind HTTP Basic auth (all modes except anycred).
GROUPWISE_SM_MODE:
  vuln     — servlet:manager opens the servlet-manager page
  patched  — the default password was changed: servlet:manager gets 401
  anycred  — broken auth: any password for servlet opens the page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GROUPWISE_SM_MODE", "patched")
REALM = 'Basic realm="ServletManager"'

MANAGER_PAGE = (
    "<html><head><title>Novell Servlet Gateway - ServletManager</title></head><body>"
    "<h1>ServletManager</h1><h2>Servlet information</h2><table>"
    "<tr><th>Name</th><th>Class</th><th>Status</th></tr>"
    "<tr><td>webacc</td><td>com.novell.webaccess.WebAccessServlet</td><td>loaded</td></tr>"
    "<tr><td>ServletManager</td><td>com.novell.servlet.ServletManager</td><td>loaded</td></tr>"
    "</table></body></html>"
)
UNAUTH_PAGE = "<html><body><h1>401 Unauthorized</h1>ServletManager: authorization required</body></html>"


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        return base64.b64decode(header[6:].strip()).decode("latin1")
    except Exception:
        return None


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

    def _authorized(self):
        c = _creds(self.headers.get("Authorization"))
        if c is None:
            return False
        user, _, pw = c.partition(":")
        if MODE == "vuln":
            return user == "servlet" and pw == "manager"
        if MODE == "anycred":
            return user == "servlet"
        return False  # patched: default password changed

    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/")
        if path == "/servlet/ServletManager":
            if not self._authorized():
                return self._send(401, UNAUTH_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, MANAGER_PAGE)
        if path in ("", "/index.html"):
            return self._send(200, "<html><body><h1>GroupWise WebAccess</h1></body></html>")
        return self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
