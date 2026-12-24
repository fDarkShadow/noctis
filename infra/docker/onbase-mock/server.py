#!/usr/bin/env python3
# .NET Remoting over TCP on 6031. ONBASE_MODE: vuln (TimerServer registered and deserializing), patched
# (no TimerServer endpoint), echo (custom errors:
# every endpoint answers the same remoting error).
import os
import socketserver
import struct

MODE = os.environ.get("ONBASE_MODE", "patched")


def reply(message):
    body = (b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
            b"System.Runtime.Remoting.RemotingException\x00Message\x00" + message.encode() + b"\x0b")
    return b".NET\x01\x00" + struct.pack("<HHi", 2, 0, len(body)) + b"\x00\x00" + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = b""
        try:
            while not data.endswith(b"\x0b"):
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
        except OSError:
            return
        if not data.startswith(b".NET\x01\x00") or len(data) < 22:
            return
        size = struct.unpack("<i", data[18:22])[0]
        uri = data[22:22 + size].decode(errors="replace")
        name = uri.rsplit("/", 1)[-1]
        if MODE == "echo" or (MODE == "vuln" and name == "TimerServer"):
            self.request.sendall(reply("Cannot load type Noctis.Probe for this server object."))
        else:
            self.request.sendall(reply("Requested service not found. No receiver for uri /" + name))


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", 6031), Handler).serve_forever()
