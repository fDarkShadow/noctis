#!/usr/bin/env python3
"""Cleo Harmony / VLTrader / LexiCom /Synchronization mock (CVE-2024-50623).

Every reply carries the real Server header shape
"Cleo <product>/<version> (<OS>)". A VLSync "Retrieve" command reads the
file named by path= relative to the install directory:

CLEO_MODE
  vuln      5.8.0.19 — path= is not validated: "..\\" / "../" climb out of
            the install dir and the raw file bytes come back with a 200.
  patched   5.8.0.21 — traversal / absolute paths are refused.
  oldnoread 5.7.0.3 — affected version, but the traversal read is refused
            (version-only QoD 70 branch).
  blanket   5.8.0.19 — answers every Retrieve with the OS file, the control
            request for an absent file included (must stay clean).
CLEO_OS        linux (passwd) | windows (win.ini)
CLEO_PRODUCT   Harmony | VLTrader | LexiCom
CLEO_VERSION   overrides the version of the mode
CLEO_SERVER    overrides the whole Server header (e.g. "Apache" = not Cleo)

Like the real product (and the public PoCs), a Retrieve whose v= field is
not the server's own version is refused.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CLEO_MODE", "patched")
OS_NAME = os.environ.get("CLEO_OS", "linux")
PRODUCT = os.environ.get("CLEO_PRODUCT", "Harmony")
VERSION = os.environ.get("CLEO_VERSION") or {
    "vuln": "5.8.0.19",
    "blanket": "5.8.0.19",
    "oldnoread": "5.7.0.3",
}.get(MODE, "5.8.0.21")
OS_LABEL = "Windows Server 2019" if OS_NAME == "windows" else "Linux"
SERVER = os.environ.get("CLEO_SERVER") or f"Cleo {PRODUCT}/{VERSION} ({OS_LABEL})"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "cleo:x:1000:1000:Cleo MFT:/opt/cleo:/bin/bash\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"

# Install dir the relative path= is resolved against.
INSTALL = ["Program Files", "VLTrader"] if OS_NAME == "windows" else ["opt", "cleo", "Harmony"]
FILES = {("etc", "passwd"): PASSWD} if OS_NAME == "linux" else {("windows", "win.ini"): WIN_INI}


def parse_vlsync(value):
    parts = value.split(";")
    fields = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            fields[k.strip()] = v
    return parts[0].strip(), fields


def resolve(path):
    """Resolve path= against the install dir like a file system would."""
    sep_path = path.replace("\\", "/") if OS_NAME == "windows" else path
    if sep_path.startswith("/"):
        cur = []
    else:
        cur = list(INSTALL)
    for seg in sep_path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if cur:
                cur.pop()
            continue
        cur.append(seg.lower() if OS_NAME == "windows" else seg)
    return tuple(cur)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return SERVER

    def do_GET(self):
        if self.path.split("?")[0] != "/Synchronization":
            self._send(404, "Not Found", "text/html")
            return
        vlsync = self.headers.get("VLSync")
        if not vlsync:
            # Plain GET: no command, empty reply (Server header only).
            self._send(200, "")
            return
        cmd, f = parse_vlsync(vlsync)
        if cmd != "Retrieve" or f.get("v") != VERSION or "path" not in f:
            self._send(500, "")
            return
        path = f["path"]
        if MODE == "blanket":
            self._send(200, list(FILES.values())[0], "application/octet-stream")
            return
        if MODE in ("patched", "oldnoread") and (".." in path or path.startswith(("/", "\\")) or ":" in path):
            self._send(500, "")
            return
        target = resolve(path)
        if MODE == "vuln" and target in FILES:
            self._send(200, FILES[target], "application/octet-stream")
            return
        self._send(500, "")

    def do_POST(self):
        self._send(500, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
