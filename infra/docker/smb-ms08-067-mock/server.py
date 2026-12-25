#!/usr/bin/env python3
"""SMBv1 + SRVSVC mock for windows-server-service/CVE-2008-4250 (MS08-067).

MS08_067_MODE:
vuln:    NetprPathCanonicalize of a path climbing above its start returns "\\R" from outside the path.
patched: it returns ERROR_INVALID_NAME and an empty buffer.
noanon:  the anonymous session is refused.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("MS08_067_MODE", "patched")
PORT = int(os.environ.get("SMB_PORT", "445"))
UID, TID = 0x0801, 0x0802


def nbss(msg):
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def smb(req, status=0, uid=None, tid=None, body=b"\x00\x00\x00"):
    """Reply to `req` (an SMB1 message without its NBSS header)."""
    head = bytearray(req[:32])
    struct.pack_into("<I", head, 5, status)
    head[9] |= 0x80
    if uid is not None:
        struct.pack_into("<H", head, 28, uid)
    if tid is not None:
        struct.pack_into("<H", head, 24, tid)
    return nbss(bytes(head) + body)


def negotiate(req):
    if b"\x02NT LM 0.12\x00" not in req:
        return smb(req, 0xC00000BB)
    words = struct.pack("<HBHHIIIIQhB", 0, 3, 50, 1, 16644, 65536, 0, 0xF3FD, 0, 0, 8)
    return smb(req, body=bytes([17]) + words + struct.pack("<H", 8) + b"\x11" * 8)


def session_setup(req):
    if MODE == "noanon":
        return smb(req, 0xC0000022)
    words, count = req[32], struct.unpack_from("<H", req, 33 + 2 * req[32])[0]
    if words != 13 or len(req) != 35 + 2 * words + count:
        return smb(req, 0xC000000D)
    return smb(req, uid=UID, body=bytes([3]) + struct.pack("<BBHH", 0xFF, 0, 0, 0) + b"\x00\x00")


def tree_connect(req):
    if struct.unpack_from("<H", req, 28)[0] != UID or b"\\IPC$\x00?????\x00" not in req:
        return smb(req, 0xC0000022)
    return smb(req, tid=TID, body=bytes([3]) + struct.pack("<BBHH", 0xFF, 0, 0, 1) + b"\x04\x00IPC\x00")


def session_ok(req):
    return struct.unpack_from("<H", req, 28)[0] == UID and struct.unpack_from("<H", req, 24)[0] == TID


def trans_fields(req):
    """(setup words, data) of an SMB_COM_TRANSACTION request."""
    words = req[33:33 + 2 * req[32]]
    data_count, data_offset = struct.unpack_from("<HH", words, 22)
    setup = struct.unpack_from("<%dH" % words[26], words, 28)
    data = req[data_offset:data_offset + data_count]
    if len(data) != data_count:
        raise ValueError("short transaction")
    return setup, data


FID = 0x4000
NDR = bytes.fromhex("045d888aeb1cc9119fe808002b10486002000000")
SRVSVC = bytes.fromhex("c84f324b7016d30112785a47bf6ee18803000000")


def create(req):
    if not session_ok(req) or not req.endswith(b"\\BROWSER\x00"):
        return smb(req, 0xC0000034)
    words = struct.pack("<BBHBH", 0xFF, 0, 0, 0, FID) + b"\x00" * 61
    return smb(req, body=bytes([34]) + words + b"\x00\x00")


def pdu(ptype, call_id, body):
    return struct.pack("<BBBBIHHI", 5, 0, ptype, 3, 0x10, 16 + len(body), 0, call_id) + body


def rpc(data):
    ptype, call_id = data[2], struct.unpack_from("<I", data, 12)[0]
    if ptype == 11 and SRVSVC in data:
        ack = struct.pack("<HHI", 4280, 4280, 1) + struct.pack("<H", 13) + b"\\PIPE\\srvsvc\x00" + b"\x00"
        return pdu(12, call_id, ack + struct.pack("<IHH", 1, 0, 0) + NDR)
    opnum = struct.unpack_from("<H", data, 22)[0]
    climbing = "\\..\\..\\".encode("utf-16le") in data[24:]
    if ptype != 0 or opnum != 31 or not climbing:
        return pdu(3, call_id, struct.pack("<IHBBII", 0, 0, 0, 0, 0x1C010002, 0))
    if MODE == "vuln":
        out, status = "\\R7\x00".encode("utf-16le"), 0
    else:
        out, status = b"\x00" * 8, 0x7B
    stub = struct.pack("<I", len(out)) + out + struct.pack("<II", 1, status)
    return pdu(2, call_id, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub)


def transaction(req):
    if not session_ok(req):
        return smb(req, 0xC0000022)
    setup, data = trans_fields(req)
    if setup != (0x0026, FID):
        return smb(req, 0xC0000008)
    reply = rpc(data)
    words = struct.pack("<HHHHHHHHHBB", 0, len(reply), 0, 0, 56, 0, len(reply), 56, 0, 0, 0)
    return smb(req, body=bytes([10]) + words + struct.pack("<H", len(reply) + 1) + b"\x00" + reply)


HANDLERS = {0x72: negotiate, 0x73: session_setup, 0x75: tree_connect, 0xA2: create, 0x25: transaction}


def handle(conn):
    try:
        conn.settimeout(30)
        while True:
            head = conn.recv(4, socket.MSG_WAITALL)
            if len(head) < 4:
                return
            req = conn.recv(int.from_bytes(head[1:], "big"), socket.MSG_WAITALL)
            if req[:4] != b"\xffSMB":
                return
            handler = HANDLERS.get(req[4])
            conn.sendall(handler(req) if handler else smb(req, 0xC00000BB))
    except (OSError, struct.error, ValueError, IndexError):  # malformed request: just close
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
