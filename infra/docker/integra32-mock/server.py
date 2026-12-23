#!/usr/bin/env python3
"""Integra32 .NET Remoting channel on TCP 2001, replies shaped like a .NET Remoting server.

Modes: vuln (IntegraURI published), patched (no object published), echo (returns what it receives).
"""
import os
import socketserver
import struct

MODE = os.environ.get("INTEGRA32_MODE", "patched")


def reply(body):
    return b".NET\x01\x00\x02\x00\x00\x00" + struct.pack("<i", len(body)) + b"\x00\x00" + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            if MODE == "echo":
                self.request.sendall(data)
                continue
            if not data.startswith(b".NET"):
                return
            uri_len = struct.unpack("<I", data[18:22])[0]
            uri = data[22:22 + uri_len]
            body_len = struct.unpack("<i", data[10:14])[0]
            body = data[-body_len:]
            # a GetType() call and nothing else: header record, method call, names, end
            if not (body_len < 100 and b"\x15\x11\x00\x00\x00\x12\x07GetType" in body
                    and body.endswith(b"System.Object, mscorlib\x0b")):
                return
            if MODE == "vuln" and uri == b"IntegraURI":
                self.request.sendall(reply(b"System.UnitySerializationHolder"))
            else:
                self.request.sendall(reply(b"System.Runtime.Remoting.RemotingException "
                                           b"Requested Service not found"))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 2001), Handler).serve_forever()
