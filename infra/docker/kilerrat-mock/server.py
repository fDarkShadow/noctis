#!/usr/bin/env python3
"""KilerRat C2 listener mock — TCP 6666.

KILERRAT_MODE:
  vuln     frames in the KilerRat format are acknowledged with ACK + frame, others are ignored
  patched  nothing is acknowledged
  always   every frame is acknowledged (the junk control frame must keep it clean)
"""
import os
import socketserver

MODE = os.environ.get("KILERRAT_MODE", "vuln")
PORT = int(os.environ.get("KILERRAT_PORT", "6666"))


class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            data = self.request.recv(4096)
            if not data:
                return
            ok = MODE == "always" or (MODE == "vuln" and data.startswith(b"0|Kiler|") and data.endswith(b"[endof]"))
            if ok:
                self.request.sendall(b"ACK" + data)
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
