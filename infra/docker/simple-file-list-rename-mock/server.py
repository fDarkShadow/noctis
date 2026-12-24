#!/usr/bin/env python3
"""Simple File List upload then rename (CVE-2020-36847), after the 4.2.2 / 4.2.3 code.

SFL_MODE:
  vuln              4.2.2: a .png can be renamed to .php and runs
  patched           4.2.3 readme: nothing is offered to the test
  fixed_old_readme  4.2.3 code (no extension change) behind a 4.2.2 readme
  no_exec           4.2.2, the renamed file is returned as text
  no_upload         4.2.2, the list page has no upload form
"""
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _multipart(self, body):
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + body)
        fields, upload = {}, None
        for part in msg.iter_parts():
            if part.get_filename():
                upload = (part.get_filename(), part.get_payload(decode=True).decode())
            else:
                fields[part.get_param("name", header="content-disposition")] = part.get_content().strip()
        return fields, upload


def run(src):
    """What the test's PHP prints when the server runs it."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
    return "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else ""

MODE = os.environ.get("SFL_MODE", "patched")
UPLOAD, ACTION = "1111111111", "2222222222"
FILES = {}
FOLDER = "/wp-content/uploads/simple-file-list/"


def page():
    form = "" if MODE == "no_upload" else (
        '<input type="hidden" name="ee-simple-file-list-upload-nonce" value="%s" />'
        '<script>var eeSFL_ListID = 1; var eeSFL_FileUploadDir = "wp-content%%2Fuploads%%2Fsimple-file-list%%2F"; '
        'var eeSFL_TimeStamp = "1700000000"; var eeSFL_TimeStampMD5 = "%s";</script>' % (UPLOAD, "a" * 32))
    return form + '<span class="eeSFL_Hide" id="eeSFL_ActionNonce">%s</span>' % ACTION


class Handler(Base):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/simple-file-list/readme.txt":
            version = "4.2.3" if MODE == "patched" else "4.2.2"
            return self._send(200, "=== Simple File List ===\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/" and "rest_route" not in url.query:
            return self._send(200, page())
        name = url.path[len(FOLDER):] if url.path.startswith(FOLDER) else ""
        if name.endswith(".php") and name in FILES:
            if MODE == "no_exec":
                return self._send(200, FILES[name], "text/plain")
            return self._send(200, run(FILES.pop(name)))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path == "/wp-content/plugins/simple-file-list/ee-upload-engine.php":
            fields, upload = self._multipart(body)
            if fields.get("ee-simple-file-list-upload-nonce") == UPLOAD and upload and upload[0].endswith(".png"):
                FILES[upload[0]] = upload[1]
            return self._send(200, "SUCCESS")
        if self.path == "/wp-content/plugins/simple-file-list/ee-file-engine.php":
            f = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            if f.get("eeSecurity") != ACTION:
                return self._send(200, "")
            action = f.get("eeFileAction", "")
            if action.startswith("Rename|"):
                old, new = f.get("eeFileOld", ""), action.split("|", 1)[1]
                if MODE == "fixed_old_readme":
                    return self._send(200, "Changing File Extensions is Not Allowed")
                if old in FILES:
                    FILES[new] = FILES.pop(old)
            elif action == "Delete":
                FILES.pop(f.get("eeFileName", ""), None)
            return self._send(200, "SUCCESS")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
