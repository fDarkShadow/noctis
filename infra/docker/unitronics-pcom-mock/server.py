#!/usr/bin/env python3
"""Unitronics PCOM/TCP identification service on port 20256.

PCOM_MODEL is the model code of the ID reply ("2820" = V280, "13R34" = V130), PCOM_MODE=other answers
like an unrelated line service.
"""
import os
import socketserver

MODEL = os.environ.get("PCOM_MODEL", "2820")
MODE = os.environ.get("PCOM_MODE", "pcom")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        if MODE == "other":
            self.request.sendall(b"ERROR unknown command\r\n")
            return
        if len(data) < 14 or data[2] != 0x65 or data[6:13] != b"/00IDED":
            return
        body = f"00ID{MODEL:>6}A00300904".encode()
        reply = b"/A" + body + f"{sum(body) % 256:02X}".encode() + b"\r"
        self.request.sendall(data[:4] + len(reply).to_bytes(2, "little") + reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("PCOM_PORT", "20256"))), Handler).serve_forever()
