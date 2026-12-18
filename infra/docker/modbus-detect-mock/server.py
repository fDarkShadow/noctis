#!/usr/bin/env python3
"""Modbus/TCP (TCP 502) mock — answers Read Device Identification (0x2B/0x0E) for unit id 1 only.

MODBUS_MODE:
  vuln       / full device identification reply (vendor, product code, revision)
  exception  / 9-byte exception reply (function 0xAB)
  patched    / accepts the connection, never replies
  echo       / echoes every frame back
  badproto   / device-id shaped reply but with a non-zero protocol id
"""
import os
import socketserver

MODE = os.environ.get("MODBUS_MODE", "patched")
PORT = int(os.environ.get("MODBUS_PORT", "502"))
UNIT = 1


def mbap(tid, unit, pdu, proto=0):
    return tid + proto.to_bytes(2, "big") + (len(pdu) + 1).to_bytes(2, "big") + bytes([unit]) + pdu


def objs(*vals):
    return b"".join(bytes([i, len(v)]) + v for i, v in enumerate(vals))


class H(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(256)
            if not d:
                return
            if MODE == "echo":
                self.request.sendall(d)
                continue
            if MODE == "patched" or len(d) < 11 or d[7:9] != b"\x2b\x0e" or d[6] != UNIT:
                continue
            if MODE == "exception":
                self.request.sendall(mbap(d[:2], d[6], b"\xab\x01"))
                continue
            pdu = b"\x2b\x0e\x01\x01\x00\x00\x03" + objs(b"Noctis Automation", b"NX-100", b"V2.1.4")
            self.request.sendall(mbap(d[:2], d[6], pdu, proto=1 if MODE == "badproto" else 0))


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
