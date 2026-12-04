#!/usr/bin/env python3
"""Minimal Alcatel-Lucent OmniVista 8770 scheduler ORB mock (GIOP, TCP 30024).

Consumer: alcatel-omnivista/CVE-2016-9796.

Pure byte-level simulation: no subprocess, exec, eval or shell.

GIOP 1.0 requests (either byte order) are parsed with real CDR alignment:

  key "SchedulerInterface\\0"  AddJobSet(name, ...) → Reply NO_EXCEPTION
                               carrying the IOR of a new JobSet object:
                                 type id IDL:scheduler.util.nmd.alcatel.com/SCHED/JobSet:1.0
                                 one IIOP 1.0 profile (host OV_HOST, port
                                 30024, 16-byte object key last in the message)
  JobSet key                   DeleteJobSet → void reply (the job set is gone)
  any other key / operation    SYSTEM_EXCEPTION OBJECT_NOT_EXIST / BAD_OPERATION

Replies are little-endian by default, as omniORB on Windows/x86 sends them.

OV_MODE=vuln     no authentication (CVE-2016-9796): AddJobSet creates the job set.
OV_MODE=patched  access-controlled ORB: AddJobSet is refused with
                 SYSTEM_EXCEPTION NO_PERMISSION; nothing is created.
OV_MODE=other    an unrelated CORBA server: every key is OBJECT_NOT_EXIST.
OV_MODE=echo     a non-GIOP line service that echoes what it receives.
OV_HOST          host name published in the IOR (default OMNIVISTA).
OV_DELAY_MS      delay before the AddJobSet reply (late-read path).
OV_BE=1          send big-endian replies instead.

The number of job sets still alive is printed after every change, so a test
can check that the scanner deleted the job set it created.
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("OV_MODE", "patched")
PORT = int(os.environ.get("OV_PORT", "30024"))
HOST = os.environ.get("OV_HOST", "OMNIVISTA")
DELAY = int(os.environ.get("OV_DELAY_MS", "0")) / 1000.0
BE = os.environ.get("OV_BE", "0") == "1"  # big-endian replies (non-x86 ORB)
E = ">" if BE else "<"

SCHED_KEY = b"SchedulerInterface\x00"
JOBSET_TYPE = b"IDL:scheduler.util.nmd.alcatel.com/SCHED/JobSet:1.0\x00"

LOCK = threading.Lock()
JOBSETS = {}  # key bytes -> job set name
SEQ = [0x55813236]


class Marshal(Exception):
    pass


class Reader:
    """CDR reader; alignment is relative to the start of the GIOP message."""

    def __init__(self, msg, little, pos=12):
        self.m, self.le, self.p = msg, little, pos

    def align(self, n):
        self.p = (self.p + n - 1) // n * n

    def octet(self):
        if self.p + 1 > len(self.m):
            raise Marshal()
        self.p += 1
        return self.m[self.p - 1]

    def ulong(self):
        self.align(4)
        if self.p + 4 > len(self.m):
            raise Marshal()
        v = struct.unpack("<I" if self.le else ">I", self.m[self.p:self.p + 4])[0]
        self.p += 4
        return v

    def octets(self):
        n = self.ulong()
        if n > 4096 or self.p + n > len(self.m):
            raise Marshal()
        self.p += n
        return self.m[self.p - n:self.p]

    def string(self):
        raw = self.octets()
        if not raw or raw[-1] != 0 or b"\x00" in raw[:-1]:
            raise Marshal()
        return raw[:-1].decode("latin-1")


class Writer:
    """CDR writer (byte order E); offsets relative to the message start."""

    def __init__(self):
        self.b = bytearray(b"\x00" * 12)

    def ulong(self, v):
        while len(self.b) % 4:
            self.b.append(0)
        self.b += struct.pack(E + "I", v)

    def octets(self, data):
        self.ulong(len(data))
        self.b += data

    def frame(self):
        hdr = b"GIOP\x01\x00" + (b"\x00" if BE else b"\x01") + b"\x01" + struct.pack(E + "I", len(self.b) - 12)
        return hdr + bytes(self.b[12:])


def reply_header(req_id, status):
    w = Writer()
    w.ulong(0)  # service contexts
    w.ulong(req_id)
    w.ulong(status)
    return w


def sys_exception(req_id, name):
    w = reply_header(req_id, 2)  # SYSTEM_EXCEPTION
    w.octets(("IDL:omg.org/CORBA/%s:1.0" % name).encode() + b"\x00")
    w.ulong(0)  # minor
    w.ulong(1)  # completed = COMPLETED_NO
    return w.frame()


def jobset_ior_reply(req_id, key):
    w = reply_header(req_id, 0)
    w.octets(JOBSET_TYPE)
    w.ulong(1)  # one profile
    w.ulong(0)  # TAG_INTERNET_IOP
    enc = bytearray((b"\x00" if BE else b"\x01") + b"\x01\x00\x00")  # byte order, IIOP 1.0, pad
    enc += struct.pack(E + "I", len(HOST) + 1) + HOST.encode() + b"\x00"
    while len(enc) % 2:
        enc.append(0)
    enc += struct.pack(E + "H", PORT)
    while len(enc) % 4:
        enc.append(0)
    enc += struct.pack(E + "I", len(key)) + key
    w.octets(bytes(enc))
    return w.frame()


def handle_request(msg):
    r = Reader(msg, bool(msg[6] & 1))
    for _ in range(r.ulong()):  # service contexts
        r.ulong()
        r.octets()
    req_id = r.ulong()
    expect = r.octet()
    key = bytes(r.octets())
    op = r.string()
    r.octets()  # requesting principal
    out = None

    if MODE == "other":
        out = sys_exception(req_id, "OBJECT_NOT_EXIST")
    elif key == SCHED_KEY:
        if op != "AddJobSet":
            out = sys_exception(req_id, "BAD_OPERATION")
        elif MODE != "vuln":
            out = sys_exception(req_id, "NO_PERMISSION")
        else:
            name = r.string()
            with LOCK:
                SEQ[0] += 1
                new_key = (b"\x00\x00\x00\x00" + struct.pack("<I", SEQ[0])
                           + b"\xf8\xf4\x08\x00\x61\x00\x00\x00")
                JOBSETS[new_key] = name
                print("AddJobSet %s; jobsets alive: %d" % (name, len(JOBSETS)), flush=True)
            if DELAY:
                time.sleep(DELAY)
            out = jobset_ior_reply(req_id, new_key)
    elif key not in JOBSETS:
        out = sys_exception(req_id, "OBJECT_NOT_EXIST")
    elif op == "DeleteJobSet":
        with LOCK:
            name = JOBSETS.pop(key, "")
            print("DeleteJobSet %s; jobsets alive: %d" % (name, len(JOBSETS)), flush=True)
        out = reply_header(req_id, 0).frame()
    else:
        out = sys_exception(req_id, "BAD_OPERATION")
    return out if expect else None


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError()
        buf += chunk
    return buf


def client(conn):
    try:
        if MODE == "echo":
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                conn.sendall(data)
        while True:
            hdr = recv_exact(conn, 12)
            if hdr[:4] != b"GIOP":
                conn.sendall(b"GIOP\x01\x00\x01\x06\x00\x00\x00\x00")  # MessageError
                return
            size = struct.unpack("<I" if hdr[6] & 1 else ">I", hdr[8:12])[0]
            if size > 65536:
                return
            msg = hdr + recv_exact(conn, size)
            if msg[7] != 0:  # only Request messages are served
                conn.sendall(b"GIOP\x01\x00\x01\x06\x00\x00\x00\x00")
                continue
            try:
                out = handle_request(msg)
            except Marshal:
                out = sys_exception(0, "MARSHAL")
            if out:
                conn.sendall(out)
    except (ConnectionError, OSError):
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
        threading.Thread(target=client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
