#!/usr/bin/env python3
"""Mock for Synology DSM 4.x — CVE-2013-6955 imageSelector.cgi SLICEUPLOAD RCE.

SYNOLOGY_DSM_MODE:
  vuln     — POST /webman/imageSelector.cgi with `X-TYPE-NAME: SLICEUPLOAD`
             appends the uploaded slice to an in-memory copy of the file named
             by X-TMP-FILE (before the privilege check), then answers
             error_noprivilege. GET /redirect.cgi "runs" redirect.cgi: its own
             output, then the appended lines through a tiny shell emulator
             (`echo` with `$((a+b))` arithmetic, and the self-deleting
             `sed -i -e '/sed -i -e/,$d'` line, which drops the injected lines).
  patched  — the privilege check comes first: error_noprivilege, nothing is
             appended; /redirect.cgi only returns its own output.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SYNOLOGY_DSM_MODE", "patched") == "vuln"

REDIRECT_CGI = "/usr/syno/synoman/redirect.cgi"
REDIRECT_OUT = "<html><head><script>location.href='/webman/index.cgi';</script></head></html>\n"
NOPRIV = '{"errno":{"key":"error_noprivilege","section":"error"},"success":false}'

# Lines appended to redirect.cgi (per process, like a file on disk).
APPENDED = []

_ARITH = re.compile(r"\$\(\((\d+)\+(\d+)\)\)")
_SELF_DELETE = "sed -i -e '/sed -i -e/,$d' " + REDIRECT_CGI


def run_appended():
    """Execute the appended lines like sh would, return stdout."""
    global APPENDED
    out = []
    lines = list(APPENDED)  # the shell keeps reading the old inode
    for idx, raw in enumerate(lines):
        line = raw.rstrip("\r")
        if line.strip() == _SELF_DELETE:
            # Delete from the first line containing "sed -i -e" to the end.
            APPENDED = APPENDED[: APPENDED.index(raw)] if raw in APPENDED else APPENDED
        elif line.startswith("echo "):
            arg = _ARITH.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), line[5:])
            out.append(arg)
        # anything else: unknown command, stderr only
    return "\n".join(out) + ("\n" if out else "")


def extract_slice(body, boundary):
    """Content of the file part, as DSM writes the slice to X-TMP-FILE."""
    i = body.find(b'filename="')
    if i < 0:
        return b""
    j = body.find(b"\r\n\r\n", i)
    if j < 0:
        return b""
    data = body[j + 4:]
    for end in (b"\r\n  --" + boundary, b"  --" + boundary, b"\r\n--" + boundary):
        k = data.find(end)
        if k >= 0:
            return data[:k]
    return data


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
        path = self.path.split("?", 1)[0]
        if path == "/redirect.cgi":
            extra = run_appended() if VULN_MODE else ""
            self._send(200, REDIRECT_OUT + extra, "text/html")
        elif path in ("/", "/webman/index.cgi"):
            self._send(200, "<html><title>Synology DiskStation</title></html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if path != "/webman/imageSelector.cgi":
            self._send(404, "Not found")
            return
        if (VULN_MODE
                and self.headers.get("X-TYPE-NAME", "").upper() == "SLICEUPLOAD"
                and self.headers.get("X-TMP-FILE") == REDIRECT_CGI):
            m = re.search(r"boundary=([^;\s]+)", self.headers.get("Content-Type", ""))
            if m:
                data = extract_slice(body, m.group(1).encode()).decode("latin-1")
                APPENDED.extend(data.split("\n"))
        self._send(200, NOPRIV, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
