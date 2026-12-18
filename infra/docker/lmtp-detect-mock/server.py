#!/usr/bin/env python3
"""LMTP (TCP 24) mock.

LMTP_MODE:
  vuln     / 220 greeting, LHLO answered 250 (multi-line)
  smtp     / SMTP server: 220 greeting, LHLO answered 500 (unrecognized)
  patched  / accepts the connection, sends nothing
  nolhlo   / 220 greeting, never answers LHLO
"""
import os
import socketserver

MODE = os.environ.get("LMTP_MODE", "patched")
PORT = int(os.environ.get("LMTP_PORT", "24"))


class H(socketserver.StreamRequestHandler):
    def handle(self):
        if MODE == "patched":
            self.rfile.read()
            return
        self.wfile.write(b"220 mail.example.test LMTP Server (Dovecot) ready\r\n")
        for line in self.rfile:
            cmd = line.strip().upper()
            if cmd.startswith(b"LHLO"):
                if MODE == "vuln":
                    self.wfile.write(b"250-mail.example.test\r\n250-PIPELINING\r\n250 ENHANCEDSTATUSCODES\r\n")
                elif MODE == "smtp":
                    self.wfile.write(b"500 5.5.2 Error: command not recognized\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 2.0.0 Bye\r\n")
                return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
