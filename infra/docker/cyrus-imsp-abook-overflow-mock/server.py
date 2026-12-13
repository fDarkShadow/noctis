#!/usr/bin/env python3
"""Cyrus IMSP greeting mock — TCP 406.

IMSP_MODE:
  vuln     greeting announces Cyrus IMSP version 1.5
  patched  greeting announces Cyrus IMSP version 1.7a
  echo     look-alike: another daemon whose greeting merely mentions the product name
"""
import os
import socketserver

MODE = os.environ.get("IMSP_MODE", "vuln")
PORT = int(os.environ.get("IMSP_PORT", "406"))
GREETINGS = {
    "vuln": b"* OK mock.example.org Cyrus IMSP version 1.5 ready\r\n",
    "patched": b"* OK mock.example.org Cyrus IMSP version 1.7a ready\r\n",
    "echo": b"* OK mock.example.org Cyrus IMSP vendor build 2.0 ready\r\n",
}


class H(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(GREETINGS.get(MODE, GREETINGS["patched"]))
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
