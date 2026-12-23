#!/usr/bin/env python3
"""Adtec Resident Telnet Server mock (CVE-2020-36915). ADTEC_MODE: vuln (factory password), patched (changed),
other (another telnet service that echoes "connected" for anything: must stay clean)."""
import os
import socketserver

MODE = os.environ.get("ADTEC_MODE", "patched")
PORT = int(os.environ.get("ADTEC_PORT", "23"))


class H(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            banner = b"Router\r\n" if MODE == "other" else b"Adtec Resident Telnet Server...\r\n"
            self.request.sendall(banner + b"UserName:\r\n")
            user = self.rfile.readline().strip()
            self.request.sendall(user + b"\r\nPassWord:\r\n")
            password = self.rfile.readline().strip()
            if MODE == "other" or (user == b"adtec" and password == (b"none" if MODE == "vuln" else b"changed")):
                self.request.sendall(b"User adtec connected\r\n")
                self.rfile.readline()
            else:
                self.request.sendall(b"Login failed\r\n")
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
