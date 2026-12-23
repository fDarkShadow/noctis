#!/usr/bin/env python3
"""LightLLM embed-cache RPyC service (CVE-2026-103041), wire-level mock.

vuln: the frames a LightLLM 1.2.0 cache server exchanges (GETROOT, CALLATTR alloc, pickle
request, exception). The pickle is never loaded: the two factors are read from it and the
ValueError the real server would raise is emulated.
patched: the fixed build listens on 127.0.0.1 only, so the connection is closed at once.
other: an RPyC server with another root service.
"""
import os
import re
import socketserver
import struct

MODE = os.environ.get("LIGHTLLM_MODE", "patched")
PORT = int(os.environ.get("LIGHTLLM_PORT", "80"))
NAME = (b"rpyc.core.service.SlaveService" if MODE == "other"
        else b"lightllm.server.embed_cache.manager.CacheServer")


def text(value):
    return b"\x08\x0e" + bytes([len(value)]) + value


def number(value):
    digits = str(value).encode()
    return b"\x16" + bytes([len(digits)]) + digits


class Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def frame(self):
        head = self.rfile.read(5)
        if len(head) < 5:
            return b""
        return self.rfile.read(struct.unpack("!I", head[:4])[0] + 1)[:-1]

    def send(self, data):
        self.wfile.write(struct.pack("!IB", len(data), 0) + data + b"\n")
        self.wfile.flush()

    def handle(self):
        if MODE == "patched":
            return
        if self.frame() != b"\x01\x11\x50\x11\x53\x11\x51\x02":
            return
        id_pack = b"\x12" + text(NAME) + number(94000000000001) + number(140000000000001)
        self.send(b"\x02\x11\x50\x11\x54" + id_pack)
        call = self.frame()
        if not call.startswith(b"\x01\x11\x51\x11\x58") or b"alloc" not in call:
            return
        # HANDLE_PICKLE on the caller's object
        self.send(b"\x01\x11\x50\x11\x5e\x11\x52\x11\x11\x53" + id_pack + b"\x11\x51\x50")
        reply = self.frame()
        found = re.search(rb"VNOCTIS\n.*?\(I(\d+)\nI(\d+)\n", reply, re.S)
        if not reply.startswith(b"\x02\x11\x50\x11\x51") or not found:
            return
        product = int(found.group(1)) * int(found.group(2))
        message = b"invalid literal for int() with base 10: 'NOCTIS%d'" % product
        self.send(b"\x03\x11\x51" + text(b"builtins") + text(b"ValueError") + text(message))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
