#!/usr/bin/env python3
# Mock for Tautulli CVE-2025-58760 / CVE-2025-58761 — unauthenticated path
# traversal in the /image and /pms_image_proxy endpoints (2.15.3 and earlier).
#
# Models plexpy/webserve.py of the real releases:
#   /image/images/<segments>  → serve_file(join(PROG_DIR/data/interfaces/default,
#                               *segments)); a missing file gives an empty 200.
#   /pms_image_proxy?img=interfaces/default/images/<rest>
#                             → serve_file(join(PROG_DIR/data, img)); a missing
#                               file gives a 404.
# 2.16.0 adds is_subdir() to both and returns an empty 200 for a path outside
# the images directory.
#
# TAUTULLI_MODE
#   vuln    : both endpoints follow "../" (2.15.3 behaviour).
#   patched : both endpoints refuse paths outside the images dir (2.16.0).
#   blanket : a tarpit returning /etc/passwd for every request — the feed's
#             absent-file control must keep it from being reported.
# TAUTULLI_VULN_ENDPOINTS (vuln mode only)
#   both (default) | image | proxy | newsletter (CVE-2026-31831 only) — which endpoint keeps the bug, so each
#   finding's CVE attribution can be checked on its own.
# TAUTULLI_OS
#   linux (default) | windows — which system files exist.
# TAUTULLI_SERVER
#   Server header value, default "CherryPy/18.10.0". Any other value models a
#   traversable server that is not Tautulli (no /image finding expected).
import ntpath
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TAUTULLI_MODE", "patched")
VULN_EPS = os.environ.get("TAUTULLI_VULN_ENDPOINTS", "both")
OS_KIND = os.environ.get("TAUTULLI_OS", "linux")
SERVER = os.environ.get("TAUTULLI_SERVER", "CherryPy/18.10.0")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "tautulli:x:1000:1000::/config:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"

if OS_KIND == "windows":
    PROG_DIR = "c:/program files/tautulli"
    FILES = {"c:/windows/win.ini": WIN_INI}
    norm = lambda p: ntpath.normpath(p).replace("\\", "/").lower()
else:
    PROG_DIR = "/app"
    FILES = {"/etc/passwd": PASSWD}
    norm = posixpath.normpath
IMAGES_DIR = PROG_DIR + "/data/interfaces/default/images"
FILES[IMAGES_DIR + "/logo.png"] = PNG

INDEX = (
    "<!doctype html><html><head><title>Tautulli - Home</title></head>"
    "<body><div id=\"tautulli\">Tautulli</div></body></html>"
)


def is_subdir(child, parent):
    return child == parent or child.startswith(parent + "/")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _vuln(self, ep):
        return MODE == "vuln" and VULN_EPS in ("both", ep)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if path in ("/", "/home"):
            self._send(200, INDEX)
            return
        if path.startswith("/image/images/"):
            target = norm(PROG_DIR + "/data/interfaces/default/" + path[len("/image/"):])
            if not self._vuln("image") and not is_subdir(target, IMAGES_DIR):
                self._send(200, b"")  # 2.16.0: handler returns None
                return
            content = FILES.get(target)
            self._send(200, content if content is not None else b"", "image/png")
            return
        if path.startswith("/newsletter/image/images/"):
            # CVE-2026-31831: 2.16.x and earlier join the segments unchecked; 2.17.0
            # adds is_subdir() and returns an empty 200.
            target = norm(PROG_DIR + "/data/interfaces/default/" + path[len("/newsletter/image/"):])
            if not self._vuln("newsletter") and not is_subdir(target, IMAGES_DIR):
                self._send(200, b"")
                return
            content = FILES.get(target)
            self._send(200, content if content is not None else b"", "image/png")
            return
        if path == "/pms_image_proxy":
            img = parse_qs(parts.query).get("img", [""])[0]
            if img.startswith("interfaces/default/images"):
                target = norm(PROG_DIR + "/data/" + img)
                if not self._vuln("proxy") and not is_subdir(target, IMAGES_DIR):
                    self._send(200, b"")
                    return
                content = FILES.get(target)
                if content is None:
                    self._send(404, "<html><body><h2>404 Not Found</h2>"
                               "<p>Nothing matches the given URI</p></body></html>")
                else:
                    self._send(200, content, "image/" + img.rsplit(".", 1)[-1])
                return
            self._send(200, b"")
            return
        self._send(404, "<html><body><h2>404 Not Found</h2></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
