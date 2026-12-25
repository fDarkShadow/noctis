#!/usr/bin/env python3
"""NRPE v2 agent over TLS with anonymous Diffie-Hellman (the NSClient++ default).

Modes: vuln (evaluates the argument), patched (rejects nasty characters), old (old build, arguments
refused), refused (meta characters disabled), other (plain NSClient++).
"""
import os
import re
import socketserver
import ssl
import struct
import zlib

MODE = os.environ.get("OPSVIEW_MODE", "patched")
BANNER = {
    "vuln": "OpsviewAgent 0.3.9.700 2022-09-28; osname=windows",
    "old": "OpsviewAgent 0.3.9.700 2022-09-28; osname=windows",
    "patched": "OpsviewAgent 0.3.9.701 2023-03-09; osname=windows",
    "refused": "OpsviewAgent 0.3.9.700 2022-09-28; osname=windows",
    "other": "I (0.5.2.35 2018-01-28) seem to be doing fine...",
}


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("ADH:@SECLEVEL=0")
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_dh_params(os.environ.get("DH_PARAMS", "/app/dh.pem"))
    return ctx


def answer(command):
    if command == "_NRPE_CHECK":
        return BANNER[MODE]
    m = re.match(r"check_file_age!a;'NOCTIS'\+\((\d+)\*(\d+)\)\+'END'$", command)
    if not m:
        return "NRPE: Command not defined"
    if MODE == "old":
        return "NRPE: Command not defined"
    if MODE == "vuln":
        return "CRITICAL: File a does not exist\nNOCTIS%dEND" % (int(m.group(1)) * int(m.group(2)))
    return "Request contained illegal metachars!"  # patched and refused


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            conn = CTX.wrap_socket(self.request, server_side=True)
            data = b""
            while len(data) < 1036:
                chunk = conn.recv(1036 - len(data))
                if not chunk:
                    return
                data += chunk
            version, kind, crc, result = struct.unpack(">HHIH", data[:10])
            if version != 2 or kind != 1 or zlib.crc32(data[:4] + b"\0" * 4 + data[8:]) != crc:
                return
            out = answer(data[10:1034].split(b"\0")[0].decode("utf-8", "replace")).encode()
            reply = struct.pack(">HHIH", 2, 2, 0, 0) + out.ljust(1024, b"\0") + b"\0\0"
            reply = reply[:4] + struct.pack(">I", zlib.crc32(reply)) + reply[8:]
            conn.sendall(reply)
            conn.close()
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    CTX = context()
    Server(("0.0.0.0", int(os.environ.get("PORT", "5666"))), Handler).serve_forever()
