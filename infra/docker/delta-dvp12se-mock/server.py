#!/usr/bin/env python3
"""Delta PLC mock: EtherNet/IP ListIdentity on TCP 44818 and Modbus on TCP 502.

DVP_MODE: vuln | filtered (Modbus read gets no reply, IP filter) | patched (another Delta model) |
other (another vendor claiming the same name).
"""
import os
import socketserver
import struct
import threading

MODE = os.environ.get("DVP_MODE", "patched")


def identity():
    name = {"patched": b"DVP32ES2-E"}.get(MODE, b"DVP12SE")
    vendor = 1 if MODE == "other" else 799
    item = struct.pack("<H", 1) + struct.pack(">hH4s8x", 2, 44818, bytes([192, 168, 1, 5]))
    item += struct.pack("<HHHBBHI", vendor, 14, 0x15, 1, 0x20, 0, 0x11223344)
    item += bytes([len(name)]) + name + b"\x03"
    body = struct.pack("<HHH", 1, 0x000C, len(item)) + item
    return struct.pack("<HHII8sI", 0x63, len(body), 0, 0, b"\x00" * 8, 0) + body


class Enip(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(256)
        if data[:2] == b"\x63\x00":
            self.request.sendall(identity())


class Modbus(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(256)
        if MODE == "filtered" or len(data) < 12 or data[7:12] != b"\x03\x13\xe8\x00\x02":
            return
        pdu = b"\x03\x04\x00\xc8\x00\xc8"
        self.request.sendall(data[:2] + b"\x00\x00" + struct.pack(">H", len(pdu) + 1) + data[6:7] + pdu)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    enip = Server(("0.0.0.0", int(os.environ.get("ENIP_PORT", "44818"))), Enip)
    threading.Thread(target=enip.serve_forever, daemon=True).start()
    Server(("0.0.0.0", int(os.environ.get("MODBUS_PORT", "502"))), Modbus).serve_forever()
