#!/usr/bin/env python3
"""DB Broadcast Mozart FM transmitter web interface: settings, upgrade, patch and restore pages.

Files live in memory, so a request never touches the container filesystem.

MOZART_FILES_MODE:
  vuln      parameters reach the file paths unchanged (PHP 5.3 null byte truncation included)
  patched   names reduced to their base name, null byte refused, archives unpacked aside
  catchall  every request answers with an /etc/passwd body (not a Mozart)
"""
import io
import os
import posixpath
import subprocess
import tarfile
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_to_bytes, urlsplit

from mocklib import serve

MODE = os.environ.get("MOZART_FILES_MODE", "patched")
VULN = MODE == "vuln"
PASSWD = b"root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/false\n"
FS = {"/etc/passwd": PASSWD, "/var/www/settings/factory.tgz": b"factory"}
BASE = "/var/tdf/"
PAGES = {"upgrade_contents.php": ("/var/www/upload/", "deleteupgrade"),
         "patch_contents.php": ("/var/www/patch/", "deletepatch"),
         "status_contents.php": ("/var/www/settings/", "deletehidden")}


def path_of(directory, name, suffix=""):
    if not VULN:
        name = posixpath.basename(name)
    full = directory + name + suffix
    # like PHP before 5.3.4, the C layer stops at the first NUL
    return posixpath.normpath(full.split("\0")[0])


def restore(name):
    data = FS.get(path_of("/var/www/settings/", name, ".tgz"))
    if data is None or data[:2] != b"\x1f\x9d":
        return
    plain = subprocess.run(["gzip", "-dc"], input=data, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
        for member in tar.getmembers():
            if member.isfile():
                root = "/" if VULN else "/tmp/restore/"
                FS[posixpath.normpath(root + member.name)] = tar.extractfile(member).read()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        url = urlsplit(self.path)
        if not url.path.startswith(BASE):
            return None, {}
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        return url.path[len(BASE):], query

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, PASSWD, [("Content-Type", "text/plain")])
        if urlsplit(self.path).path == "/":
            return self._send(200, b"<html><head><title>FM TRANSMITTER</title></head></html>",
                              [("Content-Type", "text/html")])
        page, query = self._page()
        if page == "download_setting.php":
            name = query.get("filename", "")
            if not VULN and "\0" in name:
                return self._send(400, b"bad name")
            shown = name.split("\0")[0].replace("\r", "").replace("\n", "")
            body = FS.get(path_of("/var/www/settings/", name, ".tgz"), b"")
            return self._send(200, body, [
                ("Content-Type", "application/octet-stream"),
                ("Content-Disposition", 'attachment; filename="%s.tgz"' % shown)])
        if page == "restore_settings.php":
            restore(unquote_to_bytes(query.get("name", "")).decode("latin-1"))
            return self._send(200, b"")
        if page in PAGES:
            return self._send(200, b"<html><body><form></form></body></html>",
                              [("Content-Type", "text/html")])
        return self._send(404, b"Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        if MODE == "catchall":
            return self._send(200, PASSWD, [("Content-Type", "text/plain")])
        page, _ = self._page()
        if page not in PAGES:
            return self._send(404, b"Not found")
        directory, field = PAGES[page]
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/"):
            message = BytesParser(policy=default).parsebytes(
                b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            fields, upload = set(), None
            for part in message.iter_parts():
                fields.add(part.get_param("name", header="content-disposition"))
                if part.get_filename():
                    upload = (posixpath.basename(part.get_filename()),
                              part.get_payload(decode=True))
            if "fileupload" in fields and upload:
                FS.setdefault(directory + upload[0], upload[1])
        else:
            value = parse_qs(raw.decode("latin-1")).get(field, [""])[0]
            if value:
                suffix = ".tgz" if field == "deletehidden" else ""
                FS.pop(path_of(directory, value, suffix), None)
        return self._send(200, b"<html><body><form></form></body></html>",
                          [("Content-Type", "text/html")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
