#!/usr/bin/env python3
"""ONC-RPC mock of a Solaris NIS+ server: rpcbind + rpc.nisd (RPC program 100300 v3).

Both services listen on TCP (RFC 5531 record marking) and UDP (one datagram per message):
  - RPCBIND_PORT (111):  portmapper GETPORT (100000 v2 proc 3) and NULL (proc 0)
  - NISD_PORT (32771):   rpc.nisd, answers NULL (100300 v3 proc 0)

NISD_MODE:
  vuln             rpcbind maps 100300 v3 tcp+udp -> 32771, and 32771 answers NULL.
  udp_only         rpc.nisd registered and served over UDP only (GETPORT tcp -> 0).
  registered_dead  rpcbind maps 100300 -> 32771, but nothing listens there
                   (stale registration / filtered port).
  patched          NIS+ server disabled: GETPORT(100300) -> 0, and 32771 is another
                   RPC service that answers PROG_UNAVAIL for 100300.
  mismatch         32771 serves 100300 under another version only (PROG_MISMATCH
                   for v3); rpcbind has no v3 mapping.
  garbage          32771 / 111 answer with a non-RPC banner (not an RPC server).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("NISD_MODE", "patched")
RPCBIND_PORT = int(os.environ.get("RPCBIND_PORT", "111"))
NISD_PORT = int(os.environ.get("NISD_PORT", "32771"))
NISD_PROG = 100300


def u32(n):
    return struct.pack(">I", n)


def accepted(xid, stat, body=b""):
    # REPLY, MSG_ACCEPTED, verifier AUTH_NULL, accept_stat
    return u32(xid) + u32(1) + u32(0) + u32(0) + u32(0) + u32(stat) + body


def read_opaque_end(msg, off):
    n = struct.unpack(">I", msg[off:off + 4])[0]
    return off + 4 + n + (4 - n % 4) % 4


def registered(prot):
    if MODE in ("vuln", "registered_dead"):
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
        if prog == 100000 and vers == 2 and proc == 0:
            return accepted(xid, 0)
        if prog == 100000 and vers == 2 and proc == 3:  # PMAPPROC_GETPORT
            q_prog, q_vers, q_prot, _ = struct.unpack(">4I", args[:16])
            if q_prog == NISD_PROG and q_vers == 3 and registered(q_prot):
                return accepted(xid, 0, u32(NISD_PORT))
            return accepted(xid, 0, u32(0))
        return accepted(xid, 1)  # PROG_UNAVAIL
    # rpc.nisd listener
    if prog == NISD_PROG and MODE == "mismatch":
        return accepted(xid, 2, u32(2) + u32(2))  # PROG_MISMATCH, only v2
    if prog == NISD_PROG and (MODE == "vuln" or (MODE == "udp_only" and transport == "udp")):
        if vers != 3:
            return accepted(xid, 2, u32(3) + u32(3))  # PROG_MISMATCH
        if proc == 0:
            return accepted(xid, 0)
        # Any real NIS+ call: never parse the args (the real bug lives there).
        return accepted(xid, 4)  # GARBAGE_ARGS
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
    if MODE != "registered_dead":
        roles.append((NISD_PORT, "nisd"))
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
