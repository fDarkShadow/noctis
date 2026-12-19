#!/usr/bin/env python3
"""RPC portmapper (rpcbind, TCP 111) DUMP mock (no CVE). ONC RPC over TCP with record marking.

RPCBIND_MODE:
  vuln      PMAPPROC_DUMP returns portmapper, nfs, mountd and nlockmgr registrations
  slow      like vuln, with the reply 1 s late
  patched   accepts the connection and answers nothing (rpcbind restricted by a firewall rule)
  denied    replies PROC_UNAVAIL (accept_stat 3) to the DUMP call (must not be reported)
  noself    valid reply listing no portmapper registration (must not be reported)
  echo      sends the received bytes back (honeypot, must not be reported)
  other     answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("RPCBIND_MODE", "patched")
PORT = int(os.environ.get("RPCBIND_PORT", "111"))

REGS = [(100000, 2, 6, 111), (100000, 2, 17, 111), (100003, 3, 6, 2049), (100005, 3, 6, 20048),
        (100021, 4, 6, 40001), (100024, 1, 6, 40002)]


def u32(n):
    return struct.pack(">I", n)


def reply(xid, accept_stat, body=b""):
    msg = xid + u32(1) + u32(0) + u32(0) + u32(0) + u32(accept_stat) + body
    return u32(0x80000000 | len(msg)) + msg


def dump_body(regs):
    out = b""
    for prog, ver, proto, port in regs:
        out += u32(1) + u32(prog) + u32(ver) + u32(proto) + u32(port)
    return out + u32(0)


def recv_call(c):
    data = c.recv(2048)
    return data


def handle(c):
    try:
        c.settimeout(5)
        data = recv_call(c)
        if not data:
            return
        if MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        elif MODE in ("vuln", "slow", "denied", "noself") and len(data) >= 44:
            xid = data[4:8]
            proc = struct.unpack(">I", data[24:28])[0]
            if proc == 4:
                if MODE == "slow":
                    time.sleep(1)
                if MODE == "denied":
                    c.sendall(reply(xid, 3))
                elif MODE == "noself":
                    c.sendall(reply(xid, 0, dump_body(REGS[2:])))
                else:
                    c.sendall(reply(xid, 0, dump_body(REGS)))
        time.sleep(0.5)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
