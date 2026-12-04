#!/usr/bin/env python3
"""Mock for CVE-2017-14244 / CVE-2017-6558 — iBall Baton router password.cgi auth bypass.

vuln:    the administration pages (*.html) sit behind HTTP Basic auth, but the
         same page requested with a .cgi extension is served without it —
         /password.cgi returns the "Access Control -- Passwords" page whose
         JavaScript carries the admin / support / user passwords.
patched: .cgi pages are authenticated like the .html ones (401, same realm),
         so the TN is non-trivial (same path, no page, no leak).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("IBALL_BATON_MODE", "patched") == "vuln"

PASSWORD_PAGE = (
    "<html>\n<head>\n<meta HTTP-EQUIV='Pragma' CONTENT='no-cache'>\n"
    "<link rel=stylesheet href='stylemain.css' type='text/css'>\n"
    "<script language=\"javascript\" src=\"util.js\"></script>\n"
    "<script language=\"javascript\">\n<!-- hide\n"
    "pwdAdmin = 'N0ctisAdm1n';\n"
    "pwdSupport = 'N0ctisSupp';\n"
    "pwdUser = 'N0ctisUsr';\n\n"
    "function btnApply() {\n   var loc = 'password.cgi?';\n}\n"
    "// done hiding -->\n</script>\n</head>\n"
    "<body>\n<blockquote>\n<form>\n"
    "<b>Access Control -- Passwords</b><br><br>\n"
    "Access to your DSL router is controlled through three user accounts: admin, support, and user.<br><br>\n"
    "The user name \"admin\" has unrestricted access to change and view configuration of your DSL Router.<br><br>\n"
    "</form>\n</blockquote>\n</body>\n</html>\n"
)

UNAUTHORIZED = "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if VULN_MODE and path == "/password.cgi":
            self._send(200, PASSWORD_PAGE)
        else:
            self._send(401, UNAUTHORIZED,
                       extra=[("WWW-Authenticate", 'Basic realm="DSL Router"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
