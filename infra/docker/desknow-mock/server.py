#!/usr/bin/env python3
"""DeskNow Mail and Collaboration Server mock (CVE-2005-0332).

Serves the start page with the "DeskNow&reg; <version>" footer the product
prints. Only the version differs between modes; nothing here implements the
upload or delete traversals (the feed is a version check).

Env:
  DESKNOW_MODE     vuln (2.5.12) | patched (2.5.14)
  DESKNOW_VERSION  override the version string
  DESKNOW_CONTEXT  desknow (default: page under /desknow/) | root (/index.html)
  DESKNOW_MARK     entity (&reg;, default) | literal (®) | numeric (&#174;)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DESKNOW_MODE", "patched") == "vuln"
VERSION = os.environ.get("DESKNOW_VERSION") or ("2.5.12" if VULN_MODE else "2.5.14")
CONTEXT = os.environ.get("DESKNOW_CONTEXT", "desknow")
MARK = {"literal": "®", "numeric": "&#174;"}.get(
    os.environ.get("DESKNOW_MARK", "entity"), "&reg;")
START = "/index.html" if CONTEXT == "root" else "/desknow/index.html"

# Decoy on every page: a version-looking string NOT after the product mark
# (e.g. a bundled component), which must not be read as DeskNow's version.
PAGE = f"""<html><head><title>DeskNow - Login</title></head>
<body>
<!-- Powered by Apache Tomcat 2.4.1 -->
<form method="post" action="login.do">
User: <input name="username"> Password: <input type="password" name="password">
<input type="submit" value="Login">
</form>
<div class="footer">DeskNow{MARK} {VERSION} - Copyright &copy; 2005 Ventia Pty Ltd</div>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == START:
            self._send(200, PAGE)
        elif CONTEXT != "root" and path in ("/", "/index.html"):
            self._send(200, "<html><body>Apache Tomcat default page</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
