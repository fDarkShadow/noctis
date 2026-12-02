#!/usr/bin/env python3
"""ONC-RPC mock of an NFS server (mountd + nfsd on one TCP port, like unfs3).

Answers the RPC calls the general/nfs-world-readable-export feed sends, over TCP
with RFC 5531 record marking:
  - portmapper GETPORT (100000 v2 proc 3)  -> this same port
  - mountd EXPORT      (100005 v1/v3 proc 5)
  - mountd MNT         (100005 v3 proc 1)
  - mountd UMNT        (100005 v1/v3 proc 3)
  - nfs READDIR        (100003 v3 proc 16)

NFS_MODE:
  vuln         /srv/share exported to "*" (world); MNT returns a file handle and
               READDIR lists README.txt / backup.tar.gz.
  patched      /srv/share exported to 10.0.0.0/8 only; MNT -> MNT3ERR_ACCES.
  world_nomount  /srv/share exported to "*", but MNT -> MNT3ERR_ACCES (e.g. a server
               that demands a privileged source port): only the export list proves it.
  superfluous  empty export list (CVE-1999-0548: NFS server with nothing to serve).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("NFS_MODE", "patched")
PORT = int(os.environ.get("NFS_PORT", "20048"))

EXPORT_DIR = b"/srv/share"
FHANDLE = bytes.fromhex("6e6f63746973666800000001") + b"\x00" * 20  # 32-byte opaque fh
FILES = [b".", b"..", b"README.txt", b"backup.tar.gz"]


def xdr_u32(n):
    return struct.pack(">I", n)


def xdr_opaque(b):
    return xdr_u32(len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)


def read_opaque(buf, off):
    n = struct.unpack(">I", buf[off:off + 4])[0]
    return buf[off + 4:off + 4 + n], off + 4 + n + (4 - n % 4) % 4


def accepted(xid, stat, body=b""):
    # REPLY, MSG_ACCEPTED, verifier AUTH_NULL, accept_stat
    return xdr_u32(xid) + xdr_u32(1) + xdr_u32(0) + xdr_u32(0) + xdr_u32(0) + xdr_u32(stat) + body


def exports_body():
    if MODE == "superfluous":
        return xdr_u32(0)
    group = b"*" if MODE in ("vuln", "world_nomount") else b"10.0.0.0/8"
    return (xdr_u32(1) + xdr_opaque(EXPORT_DIR) + xdr_u32(1) + xdr_opaque(group) + xdr_u32(0)
            + xdr_u32(0))


def readdir_body():
    body = xdr_u32(0) + xdr_u32(0) + b"\x00" * 8  # NFS3_OK, no dir attrs, cookieverf
    for i, name in enumerate(FILES, 1):
        body += xdr_u32(1) + struct.pack(">Q", 1000 + i) + xdr_opaque(name) + struct.pack(">Q", i)
    return body + xdr_u32(0) + xdr_u32(1)  # no more entries, eof


def dispatch(msg):
    xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">6I", msg[:24])
    if mtype != 0 or rpcvers != 2:
        return None
    off = 24
    for _ in range(2):  # skip credential and verifier
        _, off = read_opaque(msg, off + 4)
    args = msg[off:]
    if prog == 100000 and vers == 2 and proc == 3:  # PMAPPROC_GETPORT
        return accepted(xid, 0, xdr_u32(PORT))
    if prog == 100005:
        if vers not in (1, 3):
            return accepted(xid, 2, xdr_u32(1) + xdr_u32(3))  # PROG_MISMATCH
        if proc == 0:
            return accepted(xid, 0)
        if proc == 5:  # MOUNTPROC_EXPORT
            return accepted(xid, 0, exports_body())
        if proc == 1 and vers == 3:  # MOUNTPROC3_MNT
            path, _ = read_opaque(args, 0)
            if MODE == "vuln" and path == EXPORT_DIR:
                return accepted(xid, 0, xdr_u32(0) + xdr_opaque(FHANDLE) + xdr_u32(1) + xdr_u32(1))
            return accepted(xid, 0, xdr_u32(13))  # MNT3ERR_ACCES
        if proc == 3:  # MOUNTPROC_UMNT
            return accepted(xid, 0)
        return accepted(xid, 3)  # PROC_UNAVAIL
    if prog == 100003 and vers == 3 and proc == 16:  # NFSPROC3_READDIR
        fh, _ = read_opaque(args, 0)
        if MODE == "vuln" and fh == FHANDLE:
            return accepted(xid, 0, readdir_body())
        return accepted(xid, 0, xdr_u32(70) + xdr_u32(0))  # NFS3ERR_STALE
    return accepted(xid, 1)  # PROG_UNAVAIL


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle(conn):
    try:
        conn.settimeout(10)
        while True:
            hdr = recv_exact(conn, 4)
            if hdr is None:
                return
            n = struct.unpack(">I", hdr)[0] & 0x7FFFFFFF
            msg = recv_exact(conn, n)
            if msg is None or len(msg) < 40:
                return
            reply = dispatch(msg)
            if reply is None:
                return
            conn.sendall(xdr_u32(0x80000000 | len(reply)) + reply)
    except (OSError, struct.error):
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
