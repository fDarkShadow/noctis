#!/usr/bin/env python3
# Mock for Wiki Web Help <= 0.2.7 handlers/uploadimage.php unauthenticated file upload.
#
#   WWHU_MODE=vuln        : the handler stores any "imagefile" under <dir>/images/<name> and
#                           answers {'response':'ok'}; a stored .php file is "run" on GET: the mock
#                           evaluates the one statement the feed uploads (echo 'X'.(A*B).'Y';
#                           @unlink(__FILE__);), prints the product and deletes the file, like PHP.
#   WWHU_MODE=vuln_noexec : same upload, but images/ is served as static text (file stays).
#   WWHU_MODE=patched     : the handler refuses non-image uploads with an error, stores nothing.
#   WWHU_DIR=/wwh         : the application lives under that folder instead of the web root.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WWHU_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"
BASE = os.environ.get("WWHU_DIR", "")

HANDLER = BASE + "/handlers/uploadimage.php"
IMAGES = BASE + "/images/"
STORE = {}

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\*(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_upload(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return None
    boundary = b"--" + m.group(1).encode()
    for part in body.split(boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        fm = re.search(rb'name="imagefile";\s*filename="([^"]*)"', head)
        if sep and fm:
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

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith(IMAGES):
            data = STORE.get(path)
            if data is None:
                self._send(404, "Not Found")
            elif path.endswith(".php") and EXEC_PHP:
                m = PHP_SNIPPET.fullmatch(data.strip())
                out = b""
                if m:
                    out = m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode() + m.group(4)
                    if m.group(5):
                        STORE.pop(path, None)
                self._send(200, out)
            else:
                self._send(200, data, "text/plain")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if path != HANDLER:
            return self._send(404, "<html><body>404 Not Found</body></html>")
        up = parse_upload(self.headers.get("Content-Type"), body)
        if VULN and up:
            name, content = up
            STORE[IMAGES + os.path.basename(name)] = content
            self._send(200, "{'response':'ok'}", "text/plain")
        else:
            self._send(200, "{'response':'error','message':'Not an image'}", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
