#!/usr/bin/env python3
"""WebNMS Framework 5.2 mock — servlets/FetchFile directory traversal (CVE-2016-6601).

WEBNMS_MODE=vuln     FetchFile resolves `fileName` relative to the install dir
                     without rejecting `../` (5.2 / 5.2 SP1).
WEBNMS_MODE=patched  `../` in `fileName` is rejected (fixed release).
WEBNMS_OS=linux|windows  which fake filesystem the vuln mode exposes.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WEBNMS_MODE", "patched") == "vuln"
WINDOWS = os.environ.get("WEBNMS_OS", "linux") == "windows"

INSTALL_DIR = "/webnms/WebNMS" if WINDOWS else "/opt/WebNMS"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "webnms:x:1000:1000:WebNMS:/opt/WebNMS:/bin/bash\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"

# Files of the fake filesystem (lower-cased path → content).
FILES = (
    {"/windows/win.ini": WIN_INI} if WINDOWS else {"/etc/passwd": PASSWD}
)
FILES[INSTALL_DIR.lower() + "/conf/readme.txt"] = "WebNMS Framework 5.2 SP1\n"

LOGIN_PAGE = (
    "<html><head><title>WebNMS Framework</title></head>"
    "<body><h1>WebNMS Framework 5.2</h1><form action=\"/servlets/LoginServlet\">"
    "</form></body></html>"
)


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

    def _fetch_file(self, query):
        name = parse_qs(query).get("fileName", [""])[0]
        if not name:
            self._send(400, "<html><body>fileName is required</body></html>")
            return
        if not VULN_MODE and (".." in name.replace("\\", "/").split("/") or name.startswith(("/", "\\"))):
            self._send(403, "<html><body>Access denied: invalid fileName</body></html>")
            return
        # 5.2 / 5.2 SP1: joined to the install dir, `..` resolved by the filesystem.
        path = posixpath.normpath(posixpath.join(INSTALL_DIR, unquote(name).replace("\\", "/")))
        content = FILES.get(path.lower())
        if content is None:
            self._send(404, "<html><body>File not found: %s</body></html>" % name.replace("<", "&lt;"))
            return
        self._send(200, content, "application/octet-stream")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/servlets/FetchFile":
            self._fetch_file(url.query)
        elif url.path == "/servlets/FileUploadServlet":
            # The servlet only accepts PUT (what the OpenVAS NASL keys on) — on
            # both vuln and patched builds.
            self._send(405, "<html><body>HTTP method GET is not supported by this URL</body></html>")
        elif url.path in ("/", "/index.html"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
