#!/usr/bin/env python3
# Mock for pPIM (Phlatline's Personal Information Manager) <= 1.0, installed under
# /ppim/ — "login=1" authentication bypass to upload.php (CVE-2008-4425 file delete,
# CVE-2008-4428 PHP upload).
#
#   vuln         : header.html redirects every page to login.php?login=1 unless the
#                  request carries login=1, so upload.php?login=1 shows the upload
#                  form, a multipart POST stores "userfile" as /ppim/<name>, and
#                  ?mode=delfile&file=<name> deletes it. A stored .php file is "run"
#                  on GET: the mock evaluates the one statement shape the feed uploads
#                  (echo 'X'.(A+B).'Y'; @unlink(__FILE__);) — it prints the computed
#                  sum and deletes the file, like PHP would.
#   vuln_noexec  : same, but the directory does not run PHP: the stored file comes
#                  back as plain text and stays until the delfile action removes it.
#   vuln_open    : pPIM installed without password protection: upload.php serves the
#                  form without any redirect; upload runs PHP as in vuln.
#   readme_only  : upload.php removed, Readme.txt (pPIM Version 1.0) still served.
#   patched      : a protected install whose login check really holds (no fixed pPIM
#                  release exists): every page redirects to the login, with or without
#                  login=1, nothing is stored, and Readme.txt is removed.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("PPIM_MODE", "patched")
BYPASS = MODE in ("vuln", "vuln_noexec", "vuln_open")
OPEN = MODE == "vuln_open"
EXEC_PHP = MODE in ("vuln", "vuln_open")
HAS_UPLOAD = MODE != "readme_only"
HAS_README = MODE != "patched"

BASE = "/ppim/"

README = (
    "pPIM - Phlatline's Personal Information Manager\r\n"
    "Version 1.0\r\n\r\n"
    "Installation: unzip into a directory of your web server and browse to\r\n"
    "index.php. Default password is set on first login.\r\n")

LOGIN_PAGE = (
    "<html><head><title>pPIM - Login</title></head><body>\n"
    "<form method=\"post\" action=\"login.php\">Password: "
    "<input type=\"password\" name=\"password\"><input type=\"submit\" name=\"submitlogin\" "
    "value=\"Login\"></form></body></html>\n")

UPLOAD_PAGE = (
    "<html><head><title>pPIM - Upload</title></head><body>\n"
    "<h3>File Upload</h3>\n"
    "<form enctype=\"multipart/form-data\" action=\"upload.php\" method=\"POST\">\n"
    "<INPUT TYPE=\"hidden\" name=\"MAX_FILE_SIZE\" value=\"5000000\">\n"
    "<INPUT NAME=\"userfile\" TYPE=\"file\">\n"
    "<input type=\"submit\" name=\"submitupload\" value=\"submitupload\">\n"
    "</form>\n<table>{files}</table></body></html>\n")

STORE = {}  # url path -> bytes

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_upload(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return None
    boundary = b"--" + m.group(1).encode()
    name, content, submitted = None, None, False
    for part in body.split(boundary):
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        fm = re.search(rb'name="userfile";\s*filename="([^"]*)"', head)
        if fm:
            name, content = fm.group(1).decode("latin-1"), data
        elif b'name="submitupload"' in head:
            submitted = True
    if name and submitted:
        return os.path.basename(name), content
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
        return path, parse_qs(query, keep_blank_values=True)

    def _authorised(self, qs):
        # header.html: only a request carrying login=1 skips the redirect.
        if OPEN:
            return True
        return BYPASS and "login" in qs

    def _upload_page(self):
        files = "".join("<tr><td>%s</td></tr>" % p[len(BASE):] for p in STORE)
        self._send(200, UPLOAD_PAGE.replace("{files}", files))

    def _redirect_login(self):
        self._send(302, LOGIN_PAGE, extra={"Location": "login.php?login=1"})

    def do_GET(self):
        path, qs = self._split()
        if path == BASE + "Readme.txt" and HAS_README:
            self._send(200, README, "text/plain")
        elif path == BASE + "login.php":
            self._send(200, LOGIN_PAGE)
        elif path == BASE + "upload.php" and HAS_UPLOAD:
            if not self._authorised(qs):
                self._redirect_login()
                return
            if qs.get("mode", [""])[0] == "delfile":
                STORE.pop(BASE + qs.get("file", [""])[0], None)
            self._upload_page()
        elif path in STORE:
            data = STORE[path]
            if path.endswith(".php") and EXEC_PHP:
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
        path, qs = self._split()
        if path != BASE + "upload.php" or not HAS_UPLOAD:
            self._send(404, "Not Found")
            return
        if not self._authorised(qs):
            self._redirect_login()
            return
        parsed = parse_upload(self.headers.get("Content-Type"), body)
        if parsed and parsed[0]:
            STORE[BASE + parsed[0]] = parsed[1]
        self._upload_page()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
