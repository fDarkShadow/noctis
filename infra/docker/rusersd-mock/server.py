#!/usr/bin/env python3
"""ONC-RPC mock of rpcbind + rusersd (RPC program 100002 v2), UDP only.

  - RPCBIND_PORT (111):  portmapper GETPORT (100000 v2 proc 3) and NULL (proc 0)
  - RUSERSD_PORT (32772): rusersd, answers ALLNAMES (100002 v2 proc 2) with the logged-in users

RUSERSD_MODE:
  vuln       rpcbind maps 100002 v2 udp -> 32772; rusersd lists two logged-in users.
  empty      same, but nobody is logged in (empty array).
  padded     same as vuln, each string padded to its maximum width (8/8/16).
  nohost     same as vuln, but the entries carry an empty remote host (local ttys).
  patched    service disabled: GETPORT(100002) -> 0; 32772 answers PROG_UNAVAIL.
  mismatch   32772 serves 100002 under v3 only (PROG_MISMATCH for v2); no v2 mapping.
  garbage    both ports answer with a non-RPC datagram.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("RUSERSD_MODE", "patched")
RPCBIND_PORT = int(os.environ.get("RPCBIND_PORT", "111"))
RUSERSD_PORT = int(os.environ.get("RUSERSD_PORT", "32772"))
PROG = 100002


def u32(n):
    return struct.pack(">I", n)


def xstr(s, width):
    b = s.encode()
    if MODE == "padded":  # each string padded to its maximum width
        return u32(len(b)) + b + b"\0" * (width - len(b))
    return u32(len(b)) + b + b"\0" * ((4 - len(b) % 4) % 4)  # plain XDR


def accepted(xid, stat, body=b""):
    return u32(xid) + u32(1) + u32(0) + u32(0) + u32(0) + u32(stat) + body


def users():
    if MODE == "empty":
        return []
    host = "" if MODE == "nohost" else "ws01.lab"
    return [("tty1", "alice", host, 1700000000, 12), ("pts/0", "root", host, 1700000100, 0)]


def allnames():
    ents = users()
    body = u32(len(ents))
    for line, name, host, t, idle in ents:
        body += xstr(line, 8) + xstr(name, 8) + xstr(host, 16) + u32(t) + u32(idle)
    return body


def skip_opaque(msg, off):
    n = struct.unpack(">I", msg[off + 4:off + 8])[0]
    return off + 8 + n + (4 - n % 4) % 4


def dispatch(msg, role):
    xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">6I", msg[:24])
    if mtype != 0 or rpcvers != 2:
        return None
    off = skip_opaque(msg, skip_opaque(msg, 24))
    args = msg[off:]
    if role == "rpcbind":
        if prog == 100000 and vers == 2 and proc == 0:
            return accepted(xid, 0)
        if prog == 100000 and vers == 2 and proc == 3:
            q_prog, q_vers, q_prot, _ = struct.unpack(">4I", args[:16])
            if q_prog == PROG and q_vers == 2 and q_prot == 17 and MODE in ("vuln", "empty", "nohost", "padded"):
                return accepted(xid, 0, u32(RUSERSD_PORT))
            return accepted(xid, 0, u32(0))
        return accepted(xid, 1)
    if prog == PROG and MODE == "mismatch":
        return accepted(xid, 2, u32(3) + u32(3))
    if prog == PROG and MODE in ("vuln", "empty", "nohost", "padded"):
        if vers != 2:
            return accepted(xid, 2, u32(2) + u32(2))
        if proc == 0:
            return accepted(xid, 0)
        if proc == 2:
            return accepted(xid, 0, allnames())
        return accepted(xid, 3)  # PROC_UNAVAIL
    return accepted(xid, 1)


def listen_udp(port, role):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("0.0.0.0", port))
    while True:
        msg, peer = srv.recvfrom(65536)
        try:
            if MODE == "garbage":
                srv.sendto(b"not an rpc service\n", peer)
                continue
            if len(msg) < 40:
                continue
            reply = dispatch(msg, role)
            if reply is not None:
                srv.sendto(reply, peer)
        except (OSError, struct.error):
            pass


def main():
    threads = [threading.Thread(target=listen_udp, args=(RPCBIND_PORT, "rpcbind"), daemon=True),
               threading.Thread(target=listen_udp, args=(RUSERSD_PORT, "rusersd"), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
