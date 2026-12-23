#!/usr/bin/env python3
"""IBM Db2 DRDA listener (CVE-2026-10109): answers EXCSAT with EXCSATRD.

DB2_MODE: vuln (SQL11059), vuln12 (SQL12014), patched (SQL12015), derby (CSS level), echo (sends the request back).
"""
import os
import socketserver
import struct

MODE = os.environ.get("DB2_MODE", "patched")
LEVELS = {"vuln": "SQL11059", "vuln12": "SQL12014", "patched": "SQL12015", "derby": "CSS10150/10.15.2.0"}


def param(code, data):
    return struct.pack(">HH", len(data) + 4, code) + data


def excsatrd():
    cls = "QDB2/JVM" if MODE == "derby" else "QDB2/LINUXX8664"
    body = (param(0x115E, "db2sysc".encode("cp500")) + param(0x1147, cls.encode("cp500"))
            + param(0x115A, LEVELS[MODE].encode("cp500")))
    obj = param(0x1443, body)
    return struct.pack(">HBBH", len(obj) + 6, 0xD0, 0x02, 1) + obj


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        if MODE == "echo":
            self.request.sendall(data)
        elif len(data) >= 10 and data[2] == 0xD0 and data[8:10] == b"\x10\x41":
            self.request.sendall(excsatrd())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", int(os.environ.get("DB2_PORT", "50000"))), Handler) as srv:
        srv.serve_forever()
