#!/usr/bin/env python3
"""Mock of the shell that Gefen WebFWC leaves on TCP 4444 (CVE-2025-25504).

GEFEN_MODE: vuln | patched (the port asks for a login) | other (a shell on a device without
jncs.sh) | echo (the service sends every line back). It only interprets the two commands the
test sends; nothing is executed.
"""
import os
import re
import socketserver

MODE = os.environ.get("GEFEN_MODE", "patched")
SCRIPT = "/usr/local/bin/jncs.sh"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        if MODE == "patched":
            self.wfile.write(b"login: ")
        for raw in self.rfile:
            line = raw.decode("latin-1").rstrip("\r\n")
            if MODE == "echo":
                self.wfile.write(raw)
                continue
            if MODE == "patched":
                self.wfile.write(b"Password: ")
                continue
            for command in line.split(";"):
                self.wfile.write((self.run(command.strip()) + "\n").encode())

    def run(self, command):
        product = re.fullmatch(r"echo NOCTIS\$\(\((\d{1,6})\*(\d{1,6})\)\)", command)
        if product:
            return "NOCTIS%d" % (int(product[1]) * int(product[2]))
        if command == "ls " + SCRIPT:
            return SCRIPT if MODE == "vuln" else "ls: %s: No such file or directory" % SCRIPT
        return "sh: not found"


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("GEFEN_PORT", "4444"))), Handler).serve_forever()
