#!/usr/bin/env python3
"""ManageEngine ServiceDesk Plus — fosagent replication servlets mock
(CVE-2017-11511 download-snapshot, CVE-2017-11512 download-file).

SDP_MODE=vuln     the servlets resolve the path parameter without validation
                  and stream the file (traversal → OS file content).
SDP_MODE=patched  traversal sequences are rejected (403), as in the fixed build.

Run-time knobs for the vuln mode (inventory container_env):
  SDP_OS=windows|linux         which OS file the traversal reaches (default windows)
  SDP_VULN_ENDPOINTS=both|file|snapshot   which servlet is vulnerable (default both)
  SDP_REJECT_RAW_BACKSLASH=1   answer 400 to a raw "\\" in the request line, like a
                               strict Tomcat connector — only %5c-encoded payloads pass
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("SDP_MODE", "patched") == "vuln"
TARGET_OS = os.environ.get("SDP_OS", "windows").lower()
VULN_ENDPOINTS = os.environ.get("SDP_VULN_ENDPOINTS", "both").lower()
REJECT_RAW_BACKSLASH = os.environ.get("SDP_REJECT_RAW_BACKSLASH", "0") == "1"

# Base directory of the replication servlets (drive root = "/" on Windows).
BASE_DIR = "/opt/manageengine/servicedesk/fosagent/repl"

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "sdp:x:1000:1000:ServiceDesk Plus:/opt/ManageEngine:/bin/sh\n"
)
LOGIN_PAGE = (
    "<html><head><title>ManageEngine ServiceDesk Plus</title></head>"
    "<body>ManageEngine ServiceDesk Plus login</body></html>"
)


def _resolve(raw):
    """Mimic java.io.File on the configured OS: '/' is always a separator,
    '\\' only on Windows (on a Linux JVM it is an ordinary file-name character)."""
    norm = raw.replace("\\", "/") if TARGET_OS == "windows" else raw
    norm = norm.lower()
    if TARGET_OS != "windows" and ".." not in norm.split("/"):
        return ""  # no real traversal component on Linux → file not found
    if ".." not in norm:
        return None  # in-base file: not relevant to the probe
    # Resolve against the servlet's base directory: only the real OS file
    # exists, so a traversal into a missing directory finds nothing.
    resolved = posixpath.normpath(posixpath.join(BASE_DIR, norm))
    if TARGET_OS == "windows" and resolved == "/windows/win.ini":
        return WIN_INI
    if TARGET_OS == "linux" and resolved == "/etc/passwd":
        return PASSWD
    return ""  # traversal to a file that does not exist on this OS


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
        if REJECT_RAW_BACKSLASH and "\\" in self.path:
            self._send(400, "Invalid character found in the request target")
            return
        url = urlsplit(self.path)
        qs = parse_qs(url.query)  # percent-decodes %5c → '\', like the servlet container
        if url.path == "/fosagent/repl/download-file":
            value = qs.get("filepath", [""])[0] if qs.get("basedir") else ""
            enabled = VULN_ENDPOINTS in ("both", "file")
        elif url.path == "/fosagent/repl/download-snapshot":
            value = qs.get("name", [""])[0]
            enabled = VULN_ENDPOINTS in ("both", "snapshot")
        elif url.path in ("/", "/index.jsp"):
            self._send(200, LOGIN_PAGE, "text/html")
            return
        else:
            self._send(404, "Not found")
            return

        if not VULN_MODE or not enabled:
            if ".." in value:
                self._send(403, "Invalid file path")
            else:
                self._send(404, "File not found")
            return

        content = _resolve(value)
        if content:
            self._send(200, content, "application/octet-stream")
        else:
            self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
