#!/usr/bin/env python3
"""ONC-RPC mock of a Linux host running rpc.statd (RPC program 100024 v1) behind a
portmapper.

Both services listen on TCP (RFC 5531 record marking) and UDP (one datagram per message):
  - RPCBIND_PORT (111):  portmapper GETPORT (100000 v2 proc 3) and NULL (proc 0)
  - STATD_PORT (32765):  rpc.statd, answers NULL (100024 v1 proc 0)

STATD_MODE:
  vuln         legacy portmap 4.0: portmapper v2 only (v3/v4 -> PROG_MISMATCH 2..2);
               GETPORT(100024 v1, tcp+udp) -> 32765, which answers NULL.
  udp_only     as vuln, but statd registered and served over UDP only (GETPORT tcp -> 0).
  patched      modern rpcbind (portmapper v2, v3 and v4); statd live on 32765 as above.
  no_statd     legacy portmap, statd not registered (GETPORT(100024) -> 0).
  statd_dead   legacy portmap maps 100024 -> 32765, but nothing listens there.
  garbage      111 answers with a non-RPC banner (not an RPC server).

SM_STAT / SM_MON arguments are never parsed or logged: the real bug lives there.
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("STATD_MODE", "patched")
RPCBIND_PORT = int(os.environ.get("RPCBIND_PORT", "111"))
STATD_PORT = int(os.environ.get("STATD_PORT", "32765"))
STATD_PROG = 100024
LEGACY = MODE != "patched"


def u32(n):
    return struct.pack(">I", n)


def accepted(xid, stat, body=b""):
    # REPLY, MSG_ACCEPTED, verifier AUTH_NULL, accept_stat
    return u32(xid) + u32(1) + u32(0) + u32(0) + u32(0) + u32(stat) + body


def read_opaque_end(msg, off):
    n = struct.unpack(">I", msg[off:off + 4])[0]
    return off + 4 + n + (4 - n % 4) % 4


def registered(prot):
    if MODE in ("vuln", "patched", "statd_dead"):
        return prot in (6, 17)
    if MODE == "udp_only":
        return prot == 17
    return False


def dispatch(msg, role, transport):
    xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">6I", msg[:24])
    if mtype != 0 or rpcvers != 2:
        return None
    off = 24
    for _ in range(2):  # credential, verifier
        off = read_opaque_end(msg, off + 4)
    args = msg[off:]
    if role == "rpcbind":
        if prog != 100000:
            return accepted(xid, 1)  # PROG_UNAVAIL
        if LEGACY and vers != 2:
            return accepted(xid, 2, u32(2) + u32(2))  # PROG_MISMATCH, v2 only
        if not LEGACY and vers not in (2, 3, 4):
            return accepted(xid, 2, u32(2) + u32(4))
        if proc == 0:
            return accepted(xid, 0)
        if vers == 2 and proc == 3:  # PMAPPROC_GETPORT
            q_prog, q_vers, q_prot, _ = struct.unpack(">4I", args[:16])
            if q_prog == STATD_PROG and q_vers == 1 and registered(q_prot):
                return accepted(xid, 0, u32(STATD_PORT))
            return accepted(xid, 0, u32(0))
        return accepted(xid, 3)  # PROC_UNAVAIL
    # rpc.statd listener
    if prog == STATD_PROG and (MODE in ("vuln", "patched") or (MODE == "udp_only" and transport == "udp")):
        if vers != 1:
            return accepted(xid, 2, u32(1) + u32(1))  # PROG_MISMATCH
        if proc == 0:
            return accepted(xid, 0)
        return accepted(xid, 4)  # GARBAGE_ARGS: never parse SM_* arguments
    return accepted(xid, 1)  # PROG_UNAVAIL


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle(conn, role):
    try:
        conn.settimeout(10)
        if MODE == "garbage":
            conn.sendall(b"220 not an rpc service\r\n")
            return
        while True:
            hdr = recv_exact(conn, 4)
            if hdr is None:
                return
            n = struct.unpack(">I", hdr)[0] & 0x7FFFFFFF
            if n > 65536:
                return
            msg = recv_exact(conn, n)
            if msg is None or len(msg) < 40:
                return
            reply = dispatch(msg, role, "tcp")
            if reply is None:
                return
            conn.sendall(u32(0x80000000 | len(reply)) + reply)
    except (OSError, struct.error):
        pass
    finally:
        conn.close()


def listen_tcp(port, role):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, role), daemon=True).start()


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
            reply = dispatch(msg, role, "udp")
            if reply is not None:
                srv.sendto(reply, peer)
        except (OSError, struct.error):
            pass


def main():
    roles = [(RPCBIND_PORT, "rpcbind")]
    if MODE not in ("statd_dead", "garbage", "no_statd"):
        roles.append((STATD_PORT, "statd"))
    threads = []
    for port, role in roles:
        threads.append(threading.Thread(target=listen_tcp, args=(port, role), daemon=True))
        threads.append(threading.Thread(target=listen_udp, args=(port, role), daemon=True))
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
