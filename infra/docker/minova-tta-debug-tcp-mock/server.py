#!/usr/bin/env python3
"""MINOVA TTA debug port mock (CVE-2025-7426), TCP 1604. Made from the advisory, which quotes no output.

MINOVA_MODE: vuln streams debug events (dummy account), patched accepts and stays silent,
other streams the debug output of an unrelated application.
"""
import os
import socketserver
import time

MODE = os.environ.get("MINOVA_MODE", "patched")
OUTPUT = {
    "vuln": b"DEBUG ch.minova.service.DebugServiceEvent ftp://mockuser:mockpassword@127.0.0.1/\r\n",
    "other": b"DEBUG com.example.service.DebugEvent session opened\r\n",
}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(OUTPUT.get(MODE, b""))
            time.sleep(2)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("MINOVA_PORT", "1604"))), Handler).serve_forever()
