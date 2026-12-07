#!/usr/bin/env python3
# Mock for TCExam 10.1.006 - 10.1.011 unrestricted file upload (CVE-2010-2153),
# installed under /tcexam/ like the default tarball layout.
#
#   vuln         : admin/code/tce_functions_tcecode_editor.php runs the upload loop
#                  at include time, with no authentication: a multipart POST with a
#                  `sendfile0` field and a `userfile0` file is stored as
#                  /tcexam/cache/<client file name> (extension unchecked) and the
#                  page answers 200. A stored .php file is "run" on GET: the mock
#                  evaluates the one statement shape the feed uploads
#                  (echo 'X'.(A+B).'Y'; @unlink(__FILE__);) - it prints the computed
#                  sum and deletes the file, like PHP would.
#   vuln_noexec  : same upload, but cache/ is served as static files: the stored
#                  file comes back as plain text and stays.
#   patched      : 10.1.012 - the script only defines functions, so the POST
#                  stores nothing (the page is empty, 200).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TCEXAM_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"

BASE = "/tcexam/"
SCRIPT = BASE + "admin/code/tce_functions_tcecode_editor.php"
CACHE = BASE + "cache/"

STORE = {}  # url path -> bytes

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_upload(ctype, body):
    """Return (has_sendfile0, (filename, content) | None) from a multipart body."""
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return False, None
    boundary = b"--" + m.group(1).encode()
    sent = False
    upload = None
    for part in body.split(boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        if re.search(rb'name=["\']?sendfile0["\']?', head) and b"filename=" not in head:
            sent = True
        fm = re.search(rb'name=["\']?userfile0["\']?;\s*filename=["\']([^"\']*)["\']', head)
        if fm:
            upload = (fm.group(1).decode("latin-1"), content)
    return sent, upload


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
        if path == SCRIPT:
            self._send(200, "")
        elif path.startswith(CACHE):
            data = STORE.get(path)
            if data is None:
                self._send(404, "Not Found")
            elif path.endswith(".php") and EXEC_PHP:
                m = PHP_SNIPPET.fullmatch(data.strip())
                out = b""
                if m:
                    out = m.group(1) + str(int(m.group(2)) + int(m.group(3))).encode() + m.group(4)
                    if m.group(5):
                        STORE.pop(path, None)
                self._send(200, out)
            else:
                self._send(200, data, "text/plain")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        path = self.path.partition("?")[0]
        if path != SCRIPT:
            self._send(404, "Not Found")
            return
        if not VULN:
            self._send(200, "")
            return
        sent, upload = parse_upload(self.headers.get("Content-Type"), body)
        if sent and upload and upload[0]:
            name, content = upload
            STORE[CACHE + name] = content
            self._send(200, '<div class="message">%s: uploaded</div>' % name)
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
