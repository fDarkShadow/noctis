#!/usr/bin/env python3
"""FortiClient EMS FCTID (TCP 8013 over TLS) mock for the version-only FortiClient EMS feeds: answers the PROBE message only.

FCT_EMSVER (7 digits, default 7002004 vuln / 7002005 patched), FCT_MODE=other answers something else.
"""
import os
import socketserver
import ssl

from mocklib import CERT_FILE, KEY_FILE

VULN_MODE = os.environ.get("FORTICLIENTEMS_MODE", "patched") == "vuln"
EMSVER = os.environ.get("FCT_EMSVER", "7002004" if VULN_MODE else "7002005")
OTHER = os.environ.get("FCT_MODE") == "other"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        try:
            while b"-END\r\n\r\n" not in data and len(data) < 8192:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
            if OTHER:
                self.request.sendall(f"HTTP/1.1 400 Bad Request\r\nX-EMSVER: |{EMSVER}|\r\n\r\n".encode())
            elif b"X-FCCK-PROBE:" in data:
                self.request.sendall(f"FCPROBERPLY: FGT|FCTEMS0000000000:ems.noctis.test|FEATURE_BITMAP|7|EMSVER|{EMSVER}|\r\n".encode())
        except (OSError, ssl.SSLError):
            pass


class TLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(CERT_FILE, KEY_FILE)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except (OSError, ssl.SSLError):
            sock.close()
            raise


if __name__ == "__main__":
    TLSServer(("0.0.0.0", int(os.environ.get("FCT_PORT", "8013"))), Handler).serve_forever()
