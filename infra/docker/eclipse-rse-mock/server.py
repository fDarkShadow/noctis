#!/usr/bin/env python3
"""Eclipse RSE dstore daemon: three request lines (user, password, port), one reply, close.
Never runs anything: the vulnerable mode only computes the sum asked for in the user name."""
import os
import re
import socketserver

MODE = os.environ.get("RSE_MODE", "patched")


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        try:
            user, _password, _port = (self.rfile.readline(4096).decode("latin-1").rstrip("\r\n") for _ in range(3))
        except OSError:
            return
        if MODE == "echo":
            self.wfile.write(user.encode("latin-1") + b"\n")
            return
        asked = re.search(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)>&2", user)
        if MODE == "vuln" and asked and ";echo success;echo DStore Server Starting...>&2;" in user:
            self.wfile.write(f"NOCTIS{int(asked.group(1)) + int(asked.group(2))}\n".encode())
        else:
            self.wfile.write(b"Authentification Failed\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("RSE_PORT", "4075"))), Handler).serve_forever()
