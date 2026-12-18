#!/usr/bin/env python3
"""Apache Cassandra Thrift RPC (TCP 9160) mock.

CASS_MODE:
  vuln     / answers an execute_cql3_query CALL with a strict binary REPLY holding the release_version column
  patched  / accepts the connection and closes it without a reply
  other    / echoes every received byte back (generic echo service)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("CASS_MODE", "patched")
PORT = int(os.environ.get("CASS_PORT", "9160"))
NAME = b"execute_cql3_query"


def s(b):
    return struct.pack(">I", len(b)) + b


def reply():
    col = b"release_version"
    ver = b"3.11.16"
    body = (b"\x0c\x00\x00"                       # success: CqlResult struct
            + b"\x08\x00\x01" + struct.pack(">I", 1)   # type = ROWS
            + b"\x0f\x00\x02\x0c" + struct.pack(">I", 1)  # rows: list<CqlRow>
            + b"\x0b\x00\x01" + s(b"local")       # key
            + b"\x0f\x00\x02\x0c" + struct.pack(">I", 1)  # columns
            + b"\x0b\x00\x01" + s(col)            # name
            + b"\x0b\x00\x02" + s(ver) + b"\x00"  # value, end Column
            + b"\x00"                             # end CqlRow
            + b"\x00"                             # end CqlResult
            + b"\x00")                            # end result
    return b"\x80\x01\x00\x02" + s(NAME) + struct.pack(">I", 0) + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(4096)
        if MODE == "vuln" and data[:4] == b"\x80\x01\x00\x01" and NAME in data and b"release_version" in data:
            c.sendall(reply())
        elif MODE == "other" and data:
            c.sendall(data)
    except OSError:
        pass
    finally:
        c.close()


def main():
    sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("0.0.0.0", PORT))
    sk.listen(16)
    while True:
        c, _ = sk.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
