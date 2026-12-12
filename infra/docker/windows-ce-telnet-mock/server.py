#!/usr/bin/env python3
"""Windows CE Telnet service mock — TCP 23.

WINCE_MODE:
  vuln     no login: greeting + "\\>" prompt, `help` lists the commands (Telnet options proposed first)
  patched  asks for a login (login:/password) and never gives the shell
  always   honeypot: non-Windows-CE greeting that still answers `help` with the command list (must stay clean)
"""
import os
import socketserver

MODE = os.environ.get("WINCE_MODE", "vuln")
PORT = int(os.environ.get("WINCE_PORT", "23"))
HELP = (b"The following commands are available:\r\n\r\nCD  CHDIR  COPY  DEL  DIR  EXIT  HELP  MD  MKDIR  MOVE  REN  TYPE\r\n\\> ")


class H(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            if MODE == "vuln":
                self.request.sendall(b"\xff\xfd\x18\xff\xfb\x01")
                self.request.sendall(b"Welcome to the Windows CE Telnet Service on WINCE\r\nPocket CMD v 6.00\r\n\\> ")
            elif MODE == "always":
                self.request.sendall(b"Router OS\r\n$ ")
            else:
                self.request.sendall(b"login: ")
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                cmd = line.replace(b"\xff", b"").strip().lower()
                if MODE == "patched":
                    self.request.sendall(b"Password: ")
                elif cmd.endswith(b"help"):
                    self.request.sendall(HELP)
                elif cmd.endswith(b"exit"):
                    return
                else:
                    self.request.sendall(b"\\> ")
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
