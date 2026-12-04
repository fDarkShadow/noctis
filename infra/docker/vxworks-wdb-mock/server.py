#!/usr/bin/env python3
"""Minimal VxWorks WDB (Wind DeBug) target agent mock — ONC-RPC over UDP 17185.

Implements WDB_TARGET_CONNECT (1), WDB_TARGET_DISCONNECT (2) and WDB_MEM_READ
(10) for program 0x55555555 version 1. As on a real agent, the connection is
keyed on the host ID (high 16 bits of the request sequence word), not on the
UDP source port, and requests other than CONNECT from a host that is not
connected fail with RPC accept status SYSTEM_ERR. A request whose checksum flag
is 0xffff must carry a valid one's-complement checksum.

WDB_MODE:
  vuln        agent enabled: connect and memory read succeed
  strict      as vuln, but drops requests whose packet size field is not
              length - 4 (exercises the standard-connect retry)
  noread      connect succeeds, WDB_MEM_READ answers WDB_ERR_MEM_ACCES (0x502)
  rpc_reject  an ONC-RPC service that answers every call PROG_UNAVAIL
              (accept status 1) — not a usable WDB agent
  patched     WDB agent disabled: no answer at all
"""
import os
import socket
import struct

MODE = os.environ.get("WDB_MODE", "patched")
PORT = int(os.environ.get("WDB_PORT", "17185"))
PROG, VERS = 0x55555555, 1
MEM_BASE = 0x00000000
MEMORY = bytes.fromhex("7c0802a69421fff093e1000c7c3f0b78")

state = {"host": None}


def checksum(data):
    s = sum(struct.unpack(">%dH" % ((len(data) - 4) // 2), data[4:4 + (len(data) - 4) // 2 * 2]))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def xdr_str(s):
    b = s.encode()
    return struct.pack(">I", len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)


def reply(xid, accept_stat, wdb_err=0, body=b""):
    hdr = struct.pack(">6I", xid, 1, 0, 0, 0, accept_stat)
    if accept_stat != 0:
        return hdr
    pkt = hdr + struct.pack(">III", 0, 0, wdb_err) + body
    pkt = pkt[:28] + struct.pack(">I", len(pkt) - 4) + pkt[32:]
    return pkt[:24] + struct.pack(">HH", 0xFFFF, checksum(pkt)) + pkt[28:]


def tgt_info():
    return (xdr_str("2.0") + struct.pack(">III", 1500, 2, 1) + xdr_str("VxWorks5.5.1")
            + struct.pack(">IIIII", 0x5A, 1, 0, 4096, 4321)
            + xdr_str("Motorola PowerPC 604")
            + xdr_str("fei(0,0)host:/vxWorks h=192.168.1.2 e=192.168.1.10 u=target pw=s3cretFtp")
            + struct.pack(">III", MEM_BASE, 0x2000000, 0) + struct.pack(">I", 0)
            + struct.pack(">II", 0x1F00000, 0x100000))


def handle(pkt):
    if MODE == "patched" or len(pkt) < 52:
        return None
    xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">6I", pkt[:24])
    if mtype != 0 or rpcvers != 2:
        return None
    if MODE == "rpc_reject":
        return reply(xid, 1)
    if prog != PROG or vers != VERS:
        return reply(xid, 1)
    flag, cks, size, seq = struct.unpack(">HHII", pkt[40:52])
    if flag == 0xFFFF:
        zeroed = pkt[:40] + b"\0\0\0\0" + pkt[44:]
        if checksum(zeroed) != cks:
            return None
    if MODE == "strict" and size != len(pkt) - 4:
        return None
    host = seq >> 16
    params = pkt[52:]
    if proc == 1:  # WDB_TARGET_CONNECT always (re)connects the caller
        state["host"] = host
        return reply(xid, 0, 0, tgt_info())
    if state["host"] != host:
        return reply(xid, 5)  # SYSTEM_ERR: not connected
    if proc == 2:  # WDB_TARGET_DISCONNECT
        state["host"] = None
        return reply(xid, 0)
    if proc == 10 and len(params) >= 12:  # WDB_MEM_READ
        addr, count, _ = struct.unpack(">III", params[:12])
        off = addr - MEM_BASE
        if MODE == "noread" or off < 0 or off + count > len(MEMORY) or count == 0:
            return reply(xid, 0, 0x502)
        data = MEMORY[off:off + count]
        body = struct.pack(">III", count, addr, count) + data + b"\0" * ((4 - count % 4) % 4)
        return reply(xid, 0, 0, body)
    return reply(xid, 3)  # PROC_UNAVAIL


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        pkt, addr = s.recvfrom(65535)
        try:
            out = handle(pkt)
        except Exception:  # malformed datagram: stay silent like the agent
            out = None
        if out:
            s.sendto(out, addr)


if __name__ == "__main__":
    main()
