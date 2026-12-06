#!/usr/bin/env python3
# Mock for TikiWiki CMS Groupware 1.9.x, installed under /tikiwiki/ — jhot.php (the
# JHot drawing applet's upload handler) stores the file posted in the "filepath" field
# under img/wiki/ without checking its extension or the session (CVE-2006-4602).
#
#   vuln         : TikiWiki <= 1.9.4. POST jhot.php (multipart, field "filepath")
#                  stores the file as /tikiwiki/img/wiki/<filename>; a stored .php
#                  file is "run" on GET: the mock evaluates the one statement shape
#                  the feed uploads (echo 'X'.(A+B).'Y'; @unlink(__FILE__);) — it
#                  prints the computed sum and deletes the file, like PHP would.
#   vuln_noexec  : same, but img/wiki/ does not run PHP: the stored file comes back as
#                  plain text (and stays).
#   patched      : TikiWiki >= 1.9.5: jhot.php still answers 200, but the upload of a
#                  .php file is refused and nothing is stored.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TIKIWIKI_MODE", "patched")
STORES_PHP = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"

BASE = "/tikiwiki/"
ALLOWED_EXT = (".gif", ".jpg", ".jpeg", ".png", ".txt")

HOME = ("<html><head><title>TikiWiki CMS/Groupware</title></head><body>\n"
        "<div id=\"tiki-main\">Welcome to TikiWiki</div></body></html>\n")

STORE = {}      # url path -> bytes

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_upload(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return None
    boundary = b"--" + m.group(1).encode()
    for part in body.split(boundary):
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        if re.search(rb'name=["\']?filepath["\']?', head):
            fm = re.search(rb'filename=["\']?([^"\';\r\n]*)', head)
            if fm:
                return os.path.basename(fm.group(1).decode("latin-1")), data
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

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path in (BASE, BASE + "tiki-index.php"):
            self._send(200, HOME)
        elif path == BASE + "jhot.php":
            self._send(200, "")
        elif path in STORE:
            data = STORE[path]
            m = PHP_SNIPPET.search(data) if path.endswith(".php") else None
            if EXEC_PHP and m:
                out = m.group(1) + str(int(m.group(2)) + int(m.group(3))).encode() + m.group(4)
                if m.group(5):
                    del STORE[path]
                self._send(200, out)
            else:
                self._send(200, data, "text/plain")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path = self.path.partition("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path != BASE + "jhot.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        upload = parse_upload(self.headers.get("Content-Type"), body)
        if upload and upload[0] and (STORES_PHP or upload[0].lower().endswith(ALLOWED_EXT)):
            STORE[BASE + "img/wiki/" + upload[0]] = upload[1]
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
