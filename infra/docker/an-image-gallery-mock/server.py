#!/usr/bin/env python3
"""An Image Gallery mock — CVE-2009-3366 (navigation.php path directory traversal).

IMGGAL_MODE:
  vuln      navigation.php lists the directory named by ?path=, so ../ reaches / (Unix listing).
  windows   same, but the root listing is a Windows one (WINDOWS, Program Files, ...).
  patched   navigation.php confines path to the gallery (lists the images only).
  decoy     traversable navigation.php but main.php does not name the product (gate; clean).
  xss       main.php writes ?show= into the page unescaped (CVE-2009-3367, reflected XSS).
  xssfixed  main.php HTML-escapes ?show= (clean).
  xssecho   main.php echoes the whole query string, whatever the parameter (generic reflector; clean).
  blanket   canned root listing for every request, main.php names the product (the absent-
            directory control must expose it; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("IMGGAL_MODE", "patched")
DIRS = ("/image_gallery", "/gallery", "/album", "")
UNIX_ROOT = ["bin", "boot", "dev", "etc", "home", "lib", "proc", "root", "sbin", "tmp", "usr", "var"]
WIN_ROOT = ["WINDOWS", "Program Files", "Documents and Settings", "boot.ini", "AUTOEXEC.BAT"]
GALLERY = ["img001.jpg", "img002.jpg", "thumbs"]


def listing(entries):
    return "<html><body><h1>An Image Gallery</h1><ul>" + "".join(
        "<li><a href='navigation.php?path=%s'>%s</a></li>" % (e, e) for e in entries) + "</ul></body></html>"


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
        path, _, query = self.path.partition("?")
        root = WIN_ROOT if MODE == "windows" else UNIX_ROOT
        if MODE == "blanket":
            return self._send(200, listing(root))
        for d in DIRS:
            if path == d + "/main.php":
                title = "Other Gallery" if MODE == "decoy" else "An Image Gallery"
                extra = ""
                if MODE in ("xss", "xssfixed"):
                    shown = unquote(query.partition("show=")[2]) if query.startswith("show=") else ""
                    extra = shown if MODE == "xss" else escape(shown)
                elif MODE == "xssecho":
                    extra = unquote(query)
                return self._send(200, "<html><head><title>%s</title></head><body>%s<div>%s</div></body></html>" % (title, title, extra))
            if path == d + "/navigation.php":
                p = unquote(query.partition("path=")[2])
                if MODE in ("vuln", "windows", "decoy") and p.startswith("../../"):
                    # climbs to / only when the target exists; an absent name yields nothing
                    tail = p.rstrip("/").rsplit("/", 1)[-1]
                    if tail == "..":
                        return self._send(200, listing(root))
                    return self._send(200, "<html><body>No such directory</body></html>")
                return self._send(200, listing(GALLERY))
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
