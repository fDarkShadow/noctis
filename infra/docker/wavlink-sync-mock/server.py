#!/usr/bin/env python3
"""WAVLINK sync_server mock (CVE-2026-89010), TCP 13136, protocol of the public PoC.

WAVLINK_MODE: vuln (a file name under ap_report reaches a shell), patched (names with shell
metacharacters are ignored), echo (reflects every message).
Files stay in memory and no command runs: for "sh <name>*" the stored script is read and only its
call-back URL is fetched.
"""
import os
import re
import socketserver
import struct
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WAVLINK_MODE", "patched")
FILES = {}
REPORT_DIR = "/tmp/sync_system/ap_report/"


class Sync(socketserver.BaseRequestHandler):
    def _read(self, size):
        data = b""
        while len(data) < size:
            chunk = self.request.recv(size - len(data))
            if not chunk:
                break
            data += chunk
        return data

    def handle(self):
        self.request.settimeout(5)
        try:
            header = self._read(128)
            if len(header) != 128 or header[0] != 5:
                return
            size = struct.unpack("<I", header[1:5])[0]
            if size > 4096:
                return
            content = self._read(size)
            if MODE == "echo":
                self.request.sendall(header + content)
                return
        except OSError:
            return
        name = header[28:].split(b"\0", 1)[0].decode("utf-8", "replace")
        if MODE == "patched" and re.search(r"[;&|`$ ]", name):
            return
        FILES[name] = content.decode("utf-8", "replace")
        m = re.search(r";cd tmp;sh (n\d+)\*$", name)
        if MODE == "vuln" and name.startswith(REPORT_DIR) and m:
            url = re.search(r"wget -q -O /dev/null '(http://[^']+)'", FILES.get("/tmp/" + m.group(1), ""))
            if url:
                try:
                    urllib.request.urlopen(url.group(1), timeout=5).close()
                except OSError:
                    pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    sync = socketserver.ThreadingTCPServer(("0.0.0.0", int(os.environ.get("WAVLINK_PORT", "13136"))), Sync)
    sync.daemon_threads = True
    threading.Thread(target=sync.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
