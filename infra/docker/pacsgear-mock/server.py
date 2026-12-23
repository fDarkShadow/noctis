#!/usr/bin/env python3
"""PACSgear .NET Remoting mock (TCP 22222 PACS Scan, TCP 9000 MediaWriter).

Reply shapes follow a .NET Remoting TcpChannel server: a BinaryMethodReturn with the return value
inline, or one carrying a RemotingException.

PACSGEAR_MODE:
  vuln     / the product object URIs answer method calls without authentication
  patched  / the channel requires authentication: every call gets an exception
  other    / another .NET Remoting application: the product URIs are not registered
  anyuri   / answers every URI with a return value (must not be reported)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("PACSGEAR_MODE", "patched")
OBJECTS = {22222: {"PGImageExchange"}, 9000: {"RemoteObj", "UIRemoteObj"}}
RECORD_HEADER = b"\x00" + struct.pack("<iiii", 0, 0, 1, 0)
ERROR_HEADER = b"\x00" + struct.pack("<iiii", 1, -1, 1, 0)


def lp(text):
    data = text.encode()[:127]
    return bytes([len(data)]) + data


# the only call the mock serves: System.Object.ToString() without arguments
CALL = (b"\x00" + struct.pack("<iiii", 0, -1, 1, 0) + b"\x15" + struct.pack("<i", 0x11)
        + b"\x12" + lp("ToString") + b"\x12" + lp("System.Object") + b"\x0b")


def reply(body):
    return b".NET\x01\x00" + struct.pack("<HHi", 2, 0, len(body)) + b"\x00\x00" + body


def value(text):
    return reply(RECORD_HEADER + b"\x16" + struct.pack("<i", 0x811) + b"\x12" + lp(text) + b"\x0b")


def error(text):
    return reply(ERROR_HEADER + b"\x16" + struct.pack("<i", 0x2211)
                 + b"System.Runtime.Remoting.RemotingException" + lp(text) + b"\x0b")


def read(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def read_string(conn):
    read(conn, 2)  # string format + encoding
    return read(conn, struct.unpack("<i", read(conn, 4))[0] & 0xFFF).decode("utf-8", "replace")


def handle(conn, port):
    try:
        conn.settimeout(5)
        magic = read(conn, 14)
        if magic[:4] != b".NET":
            return
        size = struct.unpack("<i", magic[10:14])[0] & 0xFFFF
        uri = ""
        while True:
            token = struct.unpack("<H", read(conn, 2))[0]
            if token == 0:
                break
            if token not in (4, 6):
                return
            text = read_string(conn)
            if token == 4:
                uri = text.rsplit("/", 1)[-1]
        if read(conn, size) != CALL:
            return
        known = uri in OBJECTS[port]
        if MODE == "anyuri" or (MODE == "vuln" and known):
            conn.sendall(value("Pacsgear.RemoteObject"))
        elif MODE == "patched":
            conn.sendall(error("Authentication is required"))
        else:
            conn.sendall(error("Requested Service not found"))
    except OSError:
        pass
    finally:
        conn.close()


def listen(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn, port), daemon=True).start()


if __name__ == "__main__":
    ports = list(OBJECTS)
    for extra in ports[1:]:
        threading.Thread(target=listen, args=(extra,), daemon=True).start()
    listen(ports[0])
