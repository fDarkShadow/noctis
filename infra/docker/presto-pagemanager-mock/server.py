#!/usr/bin/env python3
"""Presto! PageManager file service mock — TCP 2502.

PRESTO_MODE:
  vuln     frames naming windows/system.ini are answered with the file, other names with an error
  patched  every frame is answered with an error frame (traversal blocked)
  always   honeypot: every frame is answered with the file content (the control frame must keep it clean)
"""
import os
import socketserver

MODE = os.environ.get("PRESTO_MODE", "vuln")
PORT = int(os.environ.get("PRESTO_PORT", "2502"))
FILE = b"; for 16-bit app support\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n[mci]\r\n"


class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            data = self.request.recv(4096)
            if not data:
                return
            path = data[37:].split(b"\0", 1)[0]
            ok = MODE == "always" or (MODE == "vuln" and path.endswith(b"windows/system.ini"))
            self.request.sendall(b"\0\0\1\0" + (FILE if ok else b"ERR\0not found\0"))
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
