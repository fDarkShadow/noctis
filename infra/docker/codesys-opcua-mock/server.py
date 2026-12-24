#!/usr/bin/env python3
"""CODESYS OPC UA server (TCP 4840) mock for CVE-2025-1468: Hello, unsecured channel and GetEndpoints.

OPCUA_MODE:
  vuln     / CODESYS server that also offers Basic128Rsa15
  patched  / CODESYS server with only None and Basic256Sha256
  other    / another vendor's server offering Basic128Rsa15
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("OPCUA_MODE", "patched")
PORT = int(os.environ.get("OPCUA_PORT", "4840"))

POLICY = "http://opcfoundation.org/UA/SecurityPolicy#"


def u32(n):
    return struct.pack("<I", n)


def string(s):
    b = s.encode()
    return u32(len(b)) + b


NULL = u32(0xFFFFFFFF)
# timestamp, request handle, service result, diagnostics, empty string table, additional header
RESPONSE_HEADER = bytes(8) + u32(1) + u32(0) + b"\x00" + u32(0) + b"\x00\x00\x00"


def message(kind, body):
    return kind + b"F" + u32(len(body) + 8) + body


ACK = message(b"ACK", u32(0) + u32(65535) + u32(65535) + u32(0) + u32(0))


def open_channel():
    body = u32(7) + string(POLICY + "None") + NULL + NULL + u32(1) + u32(1)
    body += b"\x01\x00\xc1\x01" + RESPONSE_HEADER
    body += u32(0) + u32(7) + u32(99) + bytes(8) + u32(600000) + NULL
    return message(b"OPN", body)


def endpoints():
    if MODE == "other":
        app, product, name = "urn:plc:acme:OPCUA:Server", "http://acme.example/plc", "ACME OPC UA Server"
    else:
        app = "urn:plc:3S%20-%20Smart%20Software%20Solutions%20GmbH:CODESYS%20Control:OPCUA:Server"
        product, name = "http://www.3s-software.com", "CODESYS OPC UA Server"
    policies = ["None", "Basic256Sha256"]
    if MODE in ("vuln", "other"):
        policies.append("Basic128Rsa15")
    body = u32(7) + u32(99) + u32(2) + u32(2) + b"\x01\x00\xaf\x01" + RESPONSE_HEADER
    body += u32(len(policies))
    for p in policies:
        body += string("opc.tcp://plc:4840") + string(app) + string(product) + b"\x02" + string(name)
        body += u32(1 if p == "None" else 3) + string(POLICY + p)
    return message(b"MSG", body)


def handle(c):
    try:
        c.settimeout(10)
        while True:
            data = c.recv(4096)
            if data.startswith(b"HELF"):
                c.sendall(ACK)
            elif data.startswith(b"OPNF") and (POLICY + "None").encode() in data:
                c.sendall(open_channel())
            elif data.startswith(b"MSGF") and b"\x01\x00\xac\x01" in data and data[8:16] == u32(7) + u32(99):
                c.sendall(endpoints())
            else:
                return
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(32)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
