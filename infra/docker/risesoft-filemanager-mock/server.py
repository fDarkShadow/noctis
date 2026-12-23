#!/usr/bin/env python3
"""Risesoft Digital-Infrastructure fileManager mock (CVE-2026-110115 / -110116).
Files live in memory; no request touches the container filesystem."""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched (parent segments rejected) | catchall (passwd for every request)
# | other (unrelated application)
MODE = os.environ.get("RISESOFT_MODE", "patched")
ROOT = "/opt/y9/filestore"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
FILES = {"/etc/passwd": PASSWD}
NOT_FOUND = "文件不存在或路径不正确".encode()


def resolve(q):
    full = q.get("fullPath", [""])[0]
    name = q.get("fileName", [""])[0]
    if MODE != "vuln" and ".." in full + name:
        return None
    path = posixpath.normpath(ROOT + full + "/" + name)
    return re.sub(r"^/proc/self/root/", "/", path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE == "other":
            return self._send(200, b"<html>welcome</html>", "text/html")
        q = parse_qs(url.query)
        if url.path.startswith("/filemanager/file/"):
            return self._send(200, NOT_FOUND)
        if url.path == "/filemanager/rest/retrieveFileStream":
            # The real handler dereferences User-Agent: without it, no body.
            if "User-Agent" not in self.headers:
                return self._send(200)
            return self._send(200, FILES.get(resolve(q), b""))
        if url.path == "/filemanager/rest/deleteFile":
            path = resolve(q)
            if path and path.rsplit("/", 1)[-1].startswith("noctis-"):
                FILES.pop(path, None)
            return self._send(200, b"success", "text/plain")
        return self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("catchall", "other"):
            return self.do_GET()
        if url.path != "/filemanager/rest/storeFile":
            return self._send(404, b"Not Found", "text/plain")
        part = re.search(rb'name="multipartFile".*?\r\n\r\n(.*?)\r\n--', body, re.S)
        path = resolve(parse_qs(url.query))
        if not part or not path or len(part.group(1)) > 256 or len(FILES) > 64:
            return self._send(200, b"failure", "text/plain")
        FILES[path] = part.group(1)
        return self._send(200, b"success", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
