#!/usr/bin/env python3
"""Oracle GlassFish Server mock for CVE-2017-1000028 (overlong UTF-8 directory traversal).

Models the GlassFish admin console's static resource handler under
`/theme/META-INF/`.

Vuln mode (GlassFish <= 4.1.1): the path is checked for `../` BEFORE the
overlong UTF-8 sequences `%c0%ae` ('.') and `%c0%af` ('/') are decoded, so
`/theme/META-INF/%c0%ae%c0%ae/...` climbs out of the docroot. The mock decodes
the path the same way, resolves it against a docroot deep inside the GlassFish
install and serves a canned /etc/passwd (or, with GLASSFISH_OS=windows, a
canned C:\\Windows\\win.ini) when the traversal lands on it. Any other path
under /theme/META-INF/ is a 404.

Patched mode: overlong UTF-8 sequences are rejected (400) and a plain
/theme/META-INF/<file> path is a 404 — no file content, ever.

No real file is read: the disclosed content is a constant string.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GLASSFISH_MODE", "patched") == "vuln"
WINDOWS = os.environ.get("GLASSFISH_OS", "unix") == "windows"

# Seven directories deep: the feed's ten `..` segments clamp at the root.
DOCROOT = "/opt/glassfish4/glassfish/lib/install/applications/__admingui/theme/META-INF"

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "glassfish:x:1000:1000::/opt/glassfish4:/bin/sh\n"
)

FAKE_WININI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>Login</title></head>"
    "<body><h1>GlassFish Server Open Source Edition 4.1.1</h1>"
    '<form method="POST" action="j_security_check">'
    '<input name="j_username"><input name="j_password" type="password"></form>'
    "</body></html>"
)

OVERLONG = re.compile(r"%c0%a[ef]", re.IGNORECASE)


def decode_overlong(path):
    """The vulnerable decoder: overlong UTF-8 dot/slash become real ones."""
    path = re.sub(r"%c0%ae", ".", path, flags=re.IGNORECASE)
    return re.sub(r"%c0%af", "/", path, flags=re.IGNORECASE)


class Handler(BaseHTTPRequestHandler):
    server_version = "GlassFish Server Open Source Edition  4.1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "Servlet/3.1 JSP/2.3 (GlassFish Server Open Source Edition  4.1.1  Java/Oracle Corporation/1.8)")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        if raw in ("/", "/login.jsf", "/common/index.jsf"):
            self._send(200, LOGIN_PAGE)
            return
        if not raw.startswith("/theme/META-INF/"):
            self._send(404, "<html><body><h1>HTTP Status 404 - Not Found</h1></body></html>")
            return
        if not VULN_MODE:
            if OVERLONG.search(raw):
                self._send(400, "<html><body><h1>HTTP Status 400 - Bad Request</h1></body></html>")
            else:
                self._send(404, "<html><body><h1>HTTP Status 404 - Not Found</h1></body></html>")
            return
        rel = decode_overlong(raw[len("/theme/META-INF/"):])
        resolved = posixpath.normpath(posixpath.join(DOCROOT, rel))
        if not WINDOWS and resolved == "/etc/passwd":
            self._send(200, FAKE_PASSWD, "text/plain")
        elif WINDOWS and resolved.lower() == "/windows/win.ini":
            self._send(200, FAKE_WININI, "text/plain")
        else:
            self._send(404, "<html><body><h1>HTTP Status 404 - Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
