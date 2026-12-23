#!/usr/bin/env python3
# Mock of the NASA Trick variable server (TCP:80). TRICK_MODE=vuln answers var_exists; patched closes the connection
# (the fixed release drops connections from remote hosts); echo returns what it receives.
import os
import socketserver

MODE = os.environ.get("TRICK_MODE", "patched")


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        if MODE == "patched":
            return
        for line in self.rfile:
            if MODE == "echo":
                self.wfile.write(line)
            elif line.startswith(b"trick.var_exists("):
                self.wfile.write(b"1\t1\n" if b"trick_sys.sched.time_tics" in line else b"1\t0\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 80), Handler).serve_forever()
