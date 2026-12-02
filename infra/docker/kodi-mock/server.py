#!/usr/bin/env python3
"""Kodi web interface mock — CVE-2017-5982 (/image/ thumbnail handler file disclosure).

GET /image/<url-encoded image:// URL>: the path is URL-decoded once into an
image:// URL whose inner path is URL-decoded again — e.g.
/image/image%3A%2F%2F%2e%2e%252fetc%252fpasswd → image://..%2fetc%2fpasswd → ../etc/passwd.

vuln    : the inner path is resolved against KODI_CWD and the file is served if it
          exists in the fake filesystem (Kodi < 17.1 never checks for "..").
patched : any ".." segment in the inner path is rejected with 404 (as real Kodi 18.x does).

KODI_OS=linux|windows (default linux) picks the fake filesystem, KODI_CWD the base
the relative path is resolved against (default "/kodi", "C:\\Kodi" on Windows — one
level below the root, so the NASL's single "../" reaches it; set a deeper base to
exercise the feed's "../" × 8 variant). KODI_AUTH="user:pass" puts every path behind
HTTP Basic auth (401 without it), like a password-protected Kodi web server.
"""
import base64
import ntpath
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN_MODE = os.environ.get("KODI_MODE", "patched") == "vuln"
WINDOWS = os.environ.get("KODI_OS", "linux") == "windows"
CWD = os.environ.get("KODI_CWD", "C:\\Kodi" if WINDOWS else "/kodi")
AUTH = os.environ.get("KODI_AUTH", "")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "kodi:x:1000:1000:Kodi,,,:/home/kodi:/bin/bash\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"

FILES = {"c:\\windows\\win.ini": WIN_INI} if WINDOWS else {"/etc/passwd": PASSWD}

INDEX = "<!DOCTYPE html><html><head><title>Kodi</title></head><body>Kodi web interface</body></html>"


def resolve(inner):
    if WINDOWS:
        return ntpath.normpath(ntpath.join(CWD, inner.replace("/", "\\"))).lower()
    return posixpath.normpath(posixpath.join(CWD, inner))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if AUTH:
            expected = "Basic " + base64.b64encode(AUTH.encode()).decode()
            if self.headers.get("Authorization", "") != expected:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Kodi"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html")
            return
        if path.startswith("/image/"):
            url = unquote(path[len("/image/"):])
            if not url.startswith("image://"):
                self._send(404, "File not found")
                return
            inner = unquote(url[len("image://"):])
            segments = inner.replace("\\", "/").split("/")
            if not VULN_MODE and ".." in segments:
                self._send(404, "File not found")
                return
            body = FILES.get(resolve(inner))
            if body is None:
                self._send(404, "File not found")
            else:
                self._send(200, body, "application/octet-stream")
            return
        self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
