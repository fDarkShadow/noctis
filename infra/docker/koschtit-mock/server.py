#!/usr/bin/env python3
# Mock for CVE-2009-1510 — KoschtIT Image Gallery ki_base/ki_makepic.php and
# ki_base/ki_nojsdisplayimage.php "file" directory traversal.
#
# The real 1.82 scripts (as quoted in the advisory, exploit-db 8334) build
#     $file = "../ki_galleries/" . $_GET['file'];
#     $imgsize = getimagesize($file);
# with no check on "../". The 1.82 source is no longer published, so how the
# file comes back is not known: ki_makepic.php most likely renders an image
# (nothing usable for a text file) and ki_nojsdisplayimage.php an HTML page.
#
# KOS_MODE
#   vuln    : changelog.txt names KOS_VERSION (default 1.82); the scripts behave
#             as an image builder would on a text file (empty image reply,
#             HTML page) — only the version fallback can fire.
#   read    : as vuln, and the script named by KOS_READ_SCRIPT (makepic or
#             nojs, default makepic) returns the traversed file verbatim, as
#             the advisory describes — the in-band proof fires.
#   patched : changelog.txt names KOS_VERSION (default 3.2); the scripts only
#             look up basename(file) under ki_galleries/ (nothing found).
#   blanket : changelog 3.2, and every ki_base script request returns
#             /etc/passwd — the absent-file control must keep it unreported.
#   honeypot: changelog 3.2, and any file ENDING in etc/passwd returns a fake
#             /etc/passwd — the control path (same ending) must keep it
#             unreported.
# KOS_DIR     install directory, default "/koschtit" (every other path 404s).
# KOS_VERSION version written in changelog.txt (e.g. 1.82beta3, 1.83).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KOS_MODE", "patched")
DIR = os.environ.get("KOS_DIR", "/koschtit")
READ_SCRIPT = os.environ.get("KOS_READ_SCRIPT", "makepic")
DEFAULT_VERSION = "1.82" if MODE in ("vuln", "read") else "3.2"
VERSION = os.environ.get("KOS_VERSION", DEFAULT_VERSION)
BASE_DIR = "/var/www/html" + DIR + "/ki_base"

CHANGELOG = (
    "KoschtIT Image Gallery %s\n"
    "------------------------------\n"
    "- new gallery skins\n"
    "- bugfixes in the slideshow\n"
    "\n"
    "KoschtIT Image Gallery 1.5\n"
    "------------------------------\n"
    "- first public release\n" % VERSION
)

# Benign canned system file (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
FILES = {"/etc/passwd": PASSWD}


def lookup(value):
    """Resolve "../ki_galleries/" + file relative to ki_base/, like PHP does."""
    p = BASE_DIR + "/../ki_galleries/" + value
    return FILES.get(posixpath.normpath(p))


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

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        value = params.get("file", "")

        if path == DIR + "/changelog.txt":
            self._send(200, CHANGELOG, "text/plain")
            return
        if path == DIR + "/index.php" or path == DIR + "/":
            self._send(200, "<html><head><title>KoschtIT Image Gallery</title></head>"
                            "<body><div id=\"ki_gallery\"></div></body></html>")
            return

        script = None
        if path == DIR + "/ki_base/ki_makepic.php":
            script = "makepic"
        elif path == DIR + "/ki_base/ki_nojsdisplayimage.php":
            script = "nojs"
        if script is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return

        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "honeypot":
            if value.endswith("etc/passwd"):
                self._send(200, PASSWD, "text/plain")
            else:
                self._send(200, "", "image/jpeg")
            return
        if MODE == "patched":
            # basename only, looked up in ki_galleries/ (empty) — no image.
            self._send(200, "", "image/jpeg")
            return

        content = lookup(value)
        if MODE == "read" and script == READ_SCRIPT and content is not None:
            self._send(200, content, "text/plain")
            return
        if script == "makepic":
            # getimagesize() fails on a text / missing file: empty image reply.
            self._send(200, "", "image/jpeg")
        else:
            self._send(200, "<html><body><div class=\"ki_nojs\"><img src=\"ki_makepic.php?file=%s\" "
                            "alt=\"\" /></div></body></html>" % value)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
