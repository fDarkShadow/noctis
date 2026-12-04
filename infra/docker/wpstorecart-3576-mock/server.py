#!/usr/bin/env python3
# Mock for WordPress wpStoreCart 2.5.27-2.5.29 php/upload.php unauthenticated
# arbitrary file upload (CVE-2012-3576).
#
#   vuln         : upload.php has no capability check. An empty request gets the
#                  `alert("No upload found in $_FILES for Filedata")` stub; a multipart
#                  POST stores Filedata under /wp-content/uploads/wpstorecart/<name>.
#                  A stored .php file is "run" on GET: the mock evaluates the one
#                  statement shape the feed uploads (echo 'X'.(A+B).'Y'; @unlink(__FILE__);)
#                  — it prints the computed sum and deletes the file, like PHP would.
#   vuln_noexec  : same upload, but the uploads directory does not run PHP: the stored
#                  file is served back as plain text and stays (fallback branch).
#   patched      : 2.5.30 — upload.php dies with "death 1" before handling the
#                  upload, so nothing is ever stored.
# The product page is served in every mode.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPSTORECART_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"

UPLOAD_PHP = "/wp-content/plugins/wpstorecart/php/upload.php"
UPLOAD_DIR = "/wp-content/uploads/wpstorecart/"
BASES = ("", "/wordpress")

STUB = ('<script type="text/javascript">alert("No upload found in $_FILES for '
        'Filedata");</script>')
FRONT_PAGE = ('<!DOCTYPE html><html><head><meta name="generator" content="WordPress 3.4">'
              '<link rel="stylesheet" href="/wp-content/plugins/wpstorecart/wpstorecart.css">'
              '<title>Shop</title></head><body>Welcome to the store.</body></html>')

STORE = {}  # url path -> bytes

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_filedata(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return None
    boundary = b"--" + m.group(1).encode()
    for part in body.split(boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        fm = re.search(rb'name="Filedata";\s*filename="([^"]*)"', head)
        if fm:
            if content.endswith(b"\r\n"):
                content = content[:-2]
            return fm.group(1).decode("latin-1"), content
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        path = self.path.split("?", 1)[0]
        for base in BASES:
            if path == base + UPLOAD_PHP:
                return "upload", base
        if path.startswith(UPLOAD_DIR) or path.startswith("/wordpress" + UPLOAD_DIR):
            return "file", path
        if path in ("/", "/index.php", "/wordpress/", "/wordpress"):
            return "front", None
        return None, None

    def do_GET(self):
        kind, arg = self._route()
        if kind == "upload":
            self._send(200, STUB if VULN else "death 1")
        elif kind == "file":
            data = STORE.get(arg)
            if data is None:
                self._send(404, "Not Found")
            elif arg.endswith(".php") and EXEC_PHP:
                m = PHP_SNIPPET.fullmatch(data.strip())
                out = b""
                if m:
                    out = m.group(1) + str(int(m.group(2)) + int(m.group(3))).encode() + m.group(4)
                    if m.group(5):
                        STORE.pop(arg, None)
                self._send(200, out)
            else:
                self._send(200, data, "text/plain")
        elif kind == "front":
            self._send(200, FRONT_PAGE)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        kind, base = self._route()
        if kind != "upload":
            self._send(404, "Not Found")
            return
        if not VULN:
            self._send(200, "death 1")
            return
        parsed = parse_filedata(self.headers.get("Content-Type"), body)
        if not parsed:
            self._send(200, STUB)
            return
        name, content = parsed
        name = os.path.basename(name)
        STORE[base + UPLOAD_DIR + name] = content
        self._send(200, name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
