#!/usr/bin/env python3
"""Domain-controller mock for netlogon/CVE-2020-1472: endpoint mapper (TCP 135) and Netlogon (TCP 49667).

NETLOGON_MODE:
vuln:    NetrServerAuthenticate3 accepts an all-zero credential on the 30th attempt of a connection.
patched: it always answers STATUS_ACCESS_DENIED.
nodc:    the endpoint mapper knows no Netlogon endpoint (not a domain controller).

Requests are parsed (NDR strings, credential, secure channel type) so a malformed one is rejected with a fault.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("NETLOGON_MODE", "patched")
EPM_PORT = int(os.environ.get("EPM_PORT", "135"))
NETLOGON_PORT = int(os.environ.get("NETLOGON_PORT", "49667"))
NAME = "DC01"
ACCEPT_AT = 30

NDR = bytes.fromhex("045d888aeb1cc9119fe808002b10486002000000")
NETLOGON_UUID = bytes.fromhex("785634123412cdabef0001234567cffb")


def pdu(ptype, call_id, body, auth=b""):
    frag = 16 + len(body) + len(auth)
    auth_len = len(auth) - 8 if auth else 0
    return struct.pack("<BBBBIHHI", 5, 0, ptype, 3, 0x10, frag, auth_len, call_id) + body + auth


def bind_ack(call_id, auth=b""):
    body = struct.pack("<HHI", 4280, 4280, 0x1234) + struct.pack("<H", 4) + b"135\x00" + b"\x00\x00"
    body += struct.pack("<I", 1) + struct.pack("<HH", 0, 0) + NDR
    return pdu(12, call_id, body, auth)


def ntlm_challenge():
    def av(i, text):
        data = text.encode("utf-16le")
        return struct.pack("<HH", i, len(data)) + data

    info = av(2, "NOCTIS") + av(1, NAME) + struct.pack("<HH", 0, 0)
    target = "NOCTIS".encode("utf-16le")
    msg = b"NTLMSSP\x00" + struct.pack("<I", 2)
    msg += struct.pack("<HHI", len(target), len(target), 56)
    msg += struct.pack("<I", 0xE2898235) + b"\x11" * 8 + b"\x00" * 8
    msg += struct.pack("<HHI", len(info), len(info), 56 + len(target))
    msg += bytes([6, 1, 0, 0, 0, 0, 0, 15]) + target + info
    return struct.pack("<BBBBI", 10, 2, 0, 0, 79231) + msg


def response(call_id, stub):
    return pdu(2, call_id, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub)


def fault(call_id):
    return pdu(3, call_id, struct.pack("<IHBBII", 0, 0, 0, 0, 0x1C010002, 0))


def ept_map_stub():
    if MODE == "nodc":
        return b"\x00" * 24 + struct.pack("<IIII", 4, 0, 0, 0x16C9A0D6)
    floors = [
        (b"\x0d" + NETLOGON_UUID + b"\x01\x00", b"\x00\x00"),
        (b"\x0d" + NDR[:16] + b"\x02\x00", b"\x00\x00"),
        (b"\x0b", b"\x00\x00"),
        (b"\x07", struct.pack(">H", NETLOGON_PORT)),
        (b"\x09", b"\x00\x00\x00\x00"),
    ]
    tower = struct.pack("<H", len(floors))
    for lhs, rhs in floors:
        tower += struct.pack("<H", len(lhs)) + lhs + struct.pack("<H", len(rhs)) + rhs
    stub = b"\x00" * 20 + struct.pack("<IIIII", 1, 4, 0, 1, 3)
    stub += struct.pack("<II", len(tower), len(tower)) + tower
    stub += b"\x00" * (-len(stub) % 4) + struct.pack("<I", 0)
    return stub


class Reader:
    def __init__(self, stub):
        self.b, self.o = stub, 0

    def align(self):
        self.o += -self.o % 4

    def u32(self):
        v = struct.unpack_from("<I", self.b, self.o)[0]
        self.o += 4
        return v

    def raw(self, n):
        v = self.b[self.o:self.o + n]
        if len(v) != n:
            raise ValueError("short stub")
        self.o += n
        return v

    def wstr(self):
        self.align()
        maximum, offset, count = self.u32(), self.u32(), self.u32()
        data = self.raw(2 * count)
        if offset != 0 or maximum != count or not data.endswith(b"\x00\x00"):
            raise ValueError("bad string")
        return data[:-2].decode("utf-16le")


def netlogon(call_id, opnum, stub, state):
    r = Reader(stub)
    r.u32()  # PrimaryName referent
    primary = r.wstr()
    if primary != "\\\\" + NAME:
        return fault(call_id)
    if opnum == 4:  # NetrServerReqChallenge
        if r.wstr() != NAME or len(r.raw(8)) != 8 or r.o != len(stub):
            return fault(call_id)
        state["challenged"] = True
        return response(call_id, b"\x5a" * 8 + struct.pack("<I", 0))
    if opnum == 26:  # NetrServerAuthenticate3
        account = r.wstr()
        channel = struct.unpack("<H", r.raw(2))[0]
        computer = r.wstr()
        credential = r.raw(8)
        r.align()
        flags = r.u32()
        if (account, channel, computer, r.o) != (NAME + "$", 6, NAME, len(stub)) or not state.get("challenged"):
            return fault(call_id)
        state["attempts"] = state.get("attempts", 0) + 1
        ok = MODE == "vuln" and credential == b"\x00" * 8 and state["attempts"] == ACCEPT_AT
        status = 0 if ok else 0xC0000022
        return response(call_id, b"\x00" * 8 + struct.pack("<III", flags & 0x212FFFFF, 0, status))
    return fault(call_id)  # anything else, e.g. a password change, is refused


def read_pdu(conn):
    head = conn.recv(16, socket.MSG_WAITALL)
    if len(head) < 16:
        return None
    frag = struct.unpack_from("<H", head, 8)[0]
    body = conn.recv(frag - 16, socket.MSG_WAITALL) if frag > 16 else b""
    return head + body


def handle(conn, epm):
    state = {}
    try:
        conn.settimeout(60)
        while True:
            req = read_pdu(conn)
            if req is None:
                return
            ptype = req[2]
            call_id = struct.unpack_from("<I", req, 12)[0]
            if ptype == 11:  # bind
                auth_len = struct.unpack_from("<H", req, 10)[0]
                conn.sendall(bind_ack(call_id, ntlm_challenge() if auth_len and epm else b""))
            elif ptype == 0:
                opnum = struct.unpack_from("<H", req, 22)[0]
                if epm and opnum == 3:
                    conn.sendall(response(call_id, ept_map_stub()))
                elif not epm:
                    conn.sendall(netlogon(call_id, opnum, req[24:], state))
                else:
                    conn.sendall(fault(call_id))
            else:
                return
    except (OSError, struct.error, ValueError):  # malformed request: just close
        pass
    finally:
        conn.close()


def listen(port, epm):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, epm), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=listen, args=(NETLOGON_PORT, False), daemon=True).start()
    listen(EPM_PORT, True)
