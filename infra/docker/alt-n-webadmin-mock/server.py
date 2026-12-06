#!/usr/bin/env python3
"""Alt-N WebAdmin (WebAdmin.dll) login page mock.

WEBADMIN_MODE=vuln serves WebAdmin 2.0.2, patched serves 2.0.5. WEBADMIN_VERSION
overrides the version, WEBADMIN_DIR the directory holding WebAdmin.dll ("" = web
root, "/scripts", "/cgi-bin"). Paths are matched case-insensitively, as IIS and the
WebAdmin server do. Every mode also prints an MDaemon version on a line without
"WebAdmin", so a TN proves the version is read from the WebAdmin line only.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WEBADMIN_MODE", "patched") == "vuln"
VERSION = os.environ.get("WEBADMIN_VERSION") or ("2.0.2" if VULN_MODE else "2.0.5")
DIR = os.environ.get("WEBADMIN_DIR", "")
LAYOUT = os.environ.get("WEBADMIN_LAYOUT", "")

GENERIC = """<html><head><title>WebAdmin</title><script src="/js/jquery.min.js?v1.12.4"></script></head><body><form method="POST" action="login.cgi">Router webadmin login - firmware v1.0.3</form></body></html>"""

PAGE = """<html>
<head>
<title>WebAdmin</title>
</head>
<body>
<form method="POST" action="WebAdmin.dll?View=Logon">
<table>
<tr><td>User</td><td><input type="text" name="User"></td></tr>
<tr><td>Password</td><td><input type="password" name="Password"></td></tr>
<tr><td>Language</td><td><select name="languageselect"><option value="en">English</option></select></td></tr>
<tr><td>Theme</td><td><select name="Theme"><option>Heavy</option><option>Standard</option></select></td></tr>
<tr><td colspan="2"><input type="submit" name="Logon" value="Sign In"></td></tr>
</table>
</form>
<p>Manages MDaemon v2.0.1 mail server settings</p>
<p class="footer">Alt-N WebAdmin v{version}</p>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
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

    def _page(self):
        if LAYOUT == "generic":
            return GENERIC
        page = PAGE.format(version=VERSION)
        if LAYOUT == "oneline":
            page = page.replace("WebAdmin v%s</p>" % VERSION,
                                "WebAdmin v%s for MDaemon v6.8.5</p>" % VERSION)
        return page

    def do_GET(self):
        path = self.path.split("?", 1)[0].lower()
        if path == (DIR + "/webadmin.dll").lower() or (
                LAYOUT == "catchall" and path.endswith(".dll")):
            self._send(200, self._page())
        elif path == "/":
            self._send(200, "<html><body>It works</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
