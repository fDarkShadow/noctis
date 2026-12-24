#!/usr/bin/env python3
"""Entrust IFI Legacy Remoting Service mock (.NET Remoting over TCP on 9001).

Reply shapes follow a .NET Remoting TcpChannel server: a BinaryMethodReturn with the return value
inline, or one carrying a RemotingException.

IFI_MODE:
  vuln     / logfile.rem and cwPhoto.rem answer method calls without authentication
  patched  / every call gets an exception
  other    / another .NET Remoting application with its own logfile.rem but no cwPhoto.rem
  anyuri   / answers every URI with a return value (must not be reported)
"""
import os
import socketserver
import struct

MODE = os.environ.get("IFI_MODE", "patched")
OBJECTS = {"vuln": {"logfile.rem", "cwPhoto.rem"}, "other": {"logfile.rem"}}
RECORD_HEADER = b"\x00" + struct.pack("<iiii", 0, 0, 1, 0)
ERROR_HEADER = b"\x00" + struct.pack("<iiii", 1, -1, 1, 0)
# the only call the mock serves: System.Object.ToString() without arguments
CALL = (b"\x00" + struct.pack("<iiii", 0, -1, 1, 0) + b"\x15" + struct.pack("<i", 0x11)
        + b"\x12\x08ToString\x12\x0dSystem.Object\x0b")


def reply(body):
    return b".NET\x01\x00" + struct.pack("<HHi", 2, 0, len(body)) + b"\x00\x00" + body


def value(text):
    data = text.encode()
    return reply(RECORD_HEADER + b"\x16" + struct.pack("<i", 0x811) + b"\x12" + bytes([len(data)]) + data + b"\x0b")


def error(text):
    data = text.encode()
    return reply(ERROR_HEADER + b"\x16" + struct.pack("<i", 0x2211)
                 + b"System.Runtime.Remoting.RemotingException" + bytes([len(data)]) + data + b"\x0b")


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def take(self, size):
        data = self.rfile.read(size)
        if len(data) != size:
            raise OSError("closed")
        return data

    def handle(self):
        try:
            magic = self.take(14)
            if magic[:4] != b".NET":
                return
            size = struct.unpack("<i", magic[10:14])[0] & 0xFFFF
            uri = ""
            while True:
                token = struct.unpack("<H", self.take(2))[0]
                if token == 0:
                    break
                if token not in (4, 6):
                    return
                self.take(2)  # string format + encoding
                text = self.take(struct.unpack("<i", self.take(4))[0] & 0xFFF).decode("utf-8", "replace")
                if token == 4:
                    uri = text.rsplit("/", 1)[-1]
            if self.take(size) != CALL:
                return
            if MODE == "anyuri" or uri in OBJECTS.get(MODE, set()):
                self.wfile.write(value("Lab.RemoteObject"))
            elif MODE == "patched":
                self.wfile.write(error("Authentication is required"))
            else:
                self.wfile.write(error("Requested Service not found"))
        except OSError:
            pass


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.daemon_threads = True
    socketserver.ThreadingTCPServer(("0.0.0.0", 9001), Handler).serve_forever()
