#!/usr/bin/env python3
# Mock for XODA <= 0.4.5 unauthenticated arbitrary file upload (CVE-2012-10045),
# installed under /xoda/ like the default tarball layout (ROOT_DIR = files/).
#
#   vuln         : 0.4.5 — xd_check_privileges() lets a visitor with no session
#                  privileges through, so `?upload_to=` shows the "Upload a file" form
#                  and a multipart POST to `?upload` stores files_to_upload[] under
#                  /xoda/files/<name>, then answers 302 Location: <Referer>.
#                  A stored .php file is "run" on GET: the mock evaluates the one
#                  statement shape the feed uploads (echo 'X'.(A+B).'Y'; @unlink(__FILE__);)
#                  — it prints the computed sum and deletes the file, like PHP would.
#   vuln_noexec  : same upload, but files/ does not run PHP (ROOT_DIR served as
#                  static files): the stored file comes back as plain text and stays.
#   patched      : 0.4.6 — the privilege check fails for an anonymous visitor, so
#                  both requests fall through to the plain file-list page (200, no
#                  form) and nothing is stored.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("XODA_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"

BASE = "/xoda/"
FILES = BASE + "files/"

MAIN_PAGE = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
    '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    '<html><head><title>XODA</title><link rel="stylesheet" href="/xoda/style.css" '
    'type="text/css" /></head><body>\n'
    '<div id="top"><a href="/xoda/" title="XODA"><span style="color: #56a;">XO</span>'
    '<span style="color: #fa5;">D</span><span style="color: #56a;">A</span></a></div>\n'
    '<div id="nav"></div>\n'
    '<div id="current">Current directory: /&nbsp;<a href="/xoda/" title="Reload" '
    'class="tab">Reload</a>&nbsp;</div>\n'
    '<div id="act"></div>\n'
    '<div id="main"><div class="table"></div></div>\n'
    '</body></html>\n')

UPLOAD_FORM = (
    '\t<h4>Upload a file</h4>\n\t<hr class="line" />\n'
    '\t<form method="post" enctype="multipart/form-data" action="/xoda/?upload">\n'
    '\t\t&nbsp;<small>(The server limit for maximal file size is <strong>2MB</strong>.)'
    '</small><br /><br />\n'
    '\t\t<input type="file" name="files_to_upload[]" id="attachment" /><br />\n'
    '\t\t<input type="hidden" name="pwd" value="" />\n'
    '\t\t<p><input type="submit" value="upload" /></p>\n\t</form>\n\t')

STORE = {}  # url path -> bytes

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")

# xd_clean(): characters XODA strips from an uploaded file name.
BAD_CHARS = set('"\'!@#$%^&*(){}+=\\|~`/')


def parse_upload(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return None
    boundary = b"--" + m.group(1).encode()
    for part in body.split(boundary):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        fm = re.search(rb'name="files_to_upload\[\]";\s*filename="([^"]*)"', head)
        if fm:
            if content.endswith(b"\r\n"):
                content = content[:-2]
            return fm.group(1).decode("latin-1"), content
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _split(self):
        path, _, query = self.path.partition("?")
        return path, query, parse_qs(query, keep_blank_values=True)

    def do_GET(self):
        path, query, qs = self._split()
        if path == "/xoda":
            self._send(301, "", extra={"Location": BASE})
        elif path in (BASE, BASE + "index.php"):
            if "upload_to" in qs and VULN:
                self._send(200, UPLOAD_FORM)
            else:
                self._send(200, MAIN_PAGE)
        elif path.startswith(FILES):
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
        path, query, qs = self._split()
        if path not in (BASE, BASE + "index.php"):
            self._send(404, "Not Found")
            return
        if "upload" not in qs or not VULN:
            self._send(200, MAIN_PAGE)
            return
        parsed = parse_upload(self.headers.get("Content-Type"), body)
        if parsed:
            name, content = parsed
            name = "".join(c for c in name if c not in BAD_CHARS)
            if name:
                STORE[FILES + name] = content
        # header('Location:' . $_SERVER['HTTP_REFERER'])
        self._send(302, "", extra={"Location": self.headers.get("Referer", "")})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
