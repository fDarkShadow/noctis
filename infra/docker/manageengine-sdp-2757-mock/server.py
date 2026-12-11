#!/usr/bin/env python3
"""ManageEngine ServiceDesk Plus 8.0 — /workorder/FileDownload.jsp FILENAME
traversal mock (CVE-2011-2757).

SDP_MODE=vuln     FILENAME is joined to the base dir unvalidated and the file is streamed.
SDP_MODE=patched  traversal sequences are rejected (403).
SDP_OS=windows|linux  which OS file the traversal reaches (default windows).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("SDP_MODE", "patched") == "vuln"
TARGET_OS = os.environ.get("SDP_OS", "windows").lower()
BASE_DIR = "/opt/manageengine/servicedesk/applications/extracted/AdventNetServiceDesk/workorder/files"

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def _resolve(raw):
    norm = raw.replace("\\", "/") if TARGET_OS == "windows" else raw
    norm = norm.lower()
    if ".." not in norm.split("/"):
        return ""
    resolved = posixpath.normpath(posixpath.join(BASE_DIR, norm))
    if TARGET_OS == "windows" and resolved == "/windows/win.ini":
        return WIN_INI
    if TARGET_OS == "linux" and resolved == "/etc/passwd":
        return PASSWD
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/workorder/FileDownload.jsp":
            self._send(404, "Not found")
            return
        qs = parse_qs(url.query)
        value = qs.get("FILENAME", [""])[0]
        if not VULN_MODE:
            self._send(403 if ".." in value else 404, "Invalid file path")
            return
        content = _resolve(value)
        if content:
            self._send(200, content, "application/octet-stream")
        else:
            self._send(404, "File not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
