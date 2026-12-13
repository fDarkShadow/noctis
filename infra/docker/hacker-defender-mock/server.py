#!/usr/bin/env python3
"""Hacker Defender backdoor handshake mock (raw TCP).

HD_MODE:
  vuln     a known 32-byte blob is answered 0xe0, then every 0xe1 byte with 0xe2
  patched  ordinary service: closes the connection without a reply
  echo     honeypot that sends back every byte it receives
"""
import os
import socketserver

MODE = os.environ.get("HD_MODE", "patched")
PORT = int(os.environ.get("HD_PORT", "1025"))
BLOBS = [bytes.fromhex(h) for h in (
    "011e3c6c6aff99a834833824a1a4f2115ad3188dbcc43e4007a428d41848fe00".replace(" ", ""),
    "013845693a1f441289557faac09fee613f9a7e8432044e1dd7e4a8c448e89e00".replace(" ", ""),
    "019a8c66afc04a119e3f4088122c3a4a846538b0b4080bafdbce0294345f2200".replace(" ", ""),
)]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(6)
        try:
            while True:
                data = s.recv(256)
                if not data:
                    return
                if MODE == "echo":
                    s.sendall(data)
                elif MODE == "vuln":
                    if data in BLOBS:
                        s.sendall(b"\xe0")
                    elif data == b"\xe1":
                        s.sendall(b"\xe2")
                else:
                    return
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
