#!/usr/bin/env python3
"""Apache OFBiz ProgramExport (CVE-2024-32113) mock.

vuln:    /webtools/control/forgotPassword/%2e/%2e/ProgramExport evaluates the
         groovyProgram the way the feed's probe uses it: a program
         `throw new Exception('NOCTIS'+(A*B));` comes back as the page's error
         message "java.lang.Exception: NOCTIS<A*B>" (real 18.12.12 renders the
         caught exception through _ERROR_MESSAGE_). Any other program is
         reported as a compilation/runtime error that echoes nothing computed.
patched: the traversal no longer bypasses login — 302 to the login page.
"""
import os
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OFBIZ_32113_MODE", "patched") == "vuln"

PROGRAM = re.compile(
    r"""^\s*throw\s+new\s+Exception\(\s*(['"])NOCTIS\1\s*\+\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*;?\s*$"""
)

PAGE = (
    "<html><head><title>OFBiz: Web Tools: Groovy Program Export</title></head><body>"
    "<div id=\"content-messages\" class=\"content-messages errorMessage\">"
    "<p>{msg}</p></div></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", location=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def do_POST(self):
        raw_body = self._read_body()
        path_lower = self.path.lower()

        if "programexport" not in path_lower:
            self._send(404, b"Not found", "text/plain")
            return

        if not VULN_MODE or "forgotpassword/%2e/%2e/" not in path_lower:
            self._send(302, b"", location="/webtools/control/checkLogin")
            return

        program = parse_qs(raw_body.decode("latin-1")).get("groovyProgram", [""])[0]
        m = PROGRAM.match(program)
        if m:
            msg = "java.lang.Exception: NOCTIS%d" % (int(m.group(2)) * int(m.group(3)))
        else:
            msg = ("org.codehaus.groovy.control.MultipleCompilationErrorsException: "
                   "startup failed: Script1.groovy: 1: unexpected token")
        self._send(200, PAGE.format(msg=msg))

    def do_GET(self):
        self._send(200, b"<html><body>Apache OFBiz</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
