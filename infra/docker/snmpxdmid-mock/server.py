#!/usr/bin/env python3
"""ONC-RPC mock of a Solaris host running rpcbind + snmpXdmid (RPC program 100249).

Two TCP listeners, RFC 5531 record marking:
  - RPCBIND_PORT (111):    portmapper GETPORT (100000 v2 proc 3) and NULL (proc 0)
  - SNMPXDMID_PORT (32780): snmpXdmid, answers NULL (100249 v1 proc 0)

SNMPXDMID_MODE:
  vuln             rpcbind maps 100249 v1/tcp -> 32780, and 32780 answers NULL.
  registered_dead  rpcbind maps 100249 -> 32780, but nothing listens there
                   (stale registration / filtered port).
  patched          snmpXdmid disabled: GETPORT(100249) -> 0, and 32780 is another
                   RPC service that answers PROG_UNAVAIL for 100249.
  mismatch         32780 serves 100249 under another version only (PROG_MISMATCH
                   for v1); rpcbind has no v1 mapping.
  garbage          32780 / 111 answer with a non-RPC banner (not an RPC server).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SNMPXDMID_MODE", "patched")
RPCBIND_PORT = int(os.environ.get("RPCBIND_PORT", "111"))
DMI_PORT = int(os.environ.get("SNMPXDMID_PORT", "32780"))


def u32(n):
    return struct.pack(">I", n)


def accepted(xid, stat, body=b""):
    # REPLY, MSG_ACCEPTED, verifier AUTH_NULL, accept_stat
    return u32(xid) + u32(1) + u32(0) + u32(0) + u32(0) + u32(stat) + body


def read_opaque_end(msg, off):
    n = struct.unpack(">I", msg[off:off + 4])[0]
    return off + 4 + n + (4 - n % 4) % 4


def dispatch(msg, role):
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
            if q_prog == 100249 and q_vers == 1 and q_prot == 6 and MODE in ("vuln", "registered_dead"):
                return accepted(xid, 0, u32(DMI_PORT))
            return accepted(xid, 0, u32(0))
        return accepted(xid, 1)  # PROG_UNAVAIL
    # snmpXdmid listener
    if prog == 100249 and MODE == "mismatch":
        return accepted(xid, 2, u32(2) + u32(2))  # PROG_MISMATCH, only v2
    if prog == 100249 and MODE == "vuln":
        if vers != 1:
            return accepted(xid, 2, u32(1) + u32(1))  # PROG_MISMATCH
        if proc == 0:
            return accepted(xid, 0)
        # Any real DMI call: never parse the args (the real bug lives there).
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
            reply = dispatch(msg, role)
            if reply is None:
                return
            conn.sendall(u32(0x80000000 | len(reply)) + reply)
    except (OSError, struct.error):
        pass
    finally:
        conn.close()


def listen(port, role):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, role), daemon=True).start()


def main():
    threads = [threading.Thread(target=listen, args=(RPCBIND_PORT, "rpcbind"), daemon=True)]
    if MODE != "registered_dead":
        threads.append(threading.Thread(target=listen, args=(DMI_PORT, "snmpxdmid"), daemon=True))
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
