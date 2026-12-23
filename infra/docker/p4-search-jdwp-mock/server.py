#!/usr/bin/env python3
import os
import socketserver

MODE = os.environ.get("JDWP_MODE", "patched")
PORT = int(os.environ.get("PORT", "5005"))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        # modes: vuln | patched (no debug agent) | otherjvm (another application) | echo (echo service)
        self.request.settimeout(15)
        if MODE == "patched":
            return
        try:
            first = self.request.recv(14)
            if MODE == "echo":
                while first:
                    self.request.sendall(first)
                    first = self.request.recv(4096)
                return
            if first != b"JDWP-Handshake":
                return
            self.request.sendall(b"JDWP-Handshake")
            packet = self.request.recv(4096)
            if len(packet) < 15 or packet[9:11] != b"\x01\x02":
                return
            if MODE == "vuln" and packet[15:] == b"Lcom/perforce/search/Main;":
                data = (1).to_bytes(4, "big") + b"\x01" + (2).to_bytes(8, "big") + (7).to_bytes(4, "big")
            else:
                data = (0).to_bytes(4, "big")
            self.request.sendall((11 + len(data)).to_bytes(4, "big") + packet[4:8] + b"\x80\x00\x00" + data)
            self.request.recv(1)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
