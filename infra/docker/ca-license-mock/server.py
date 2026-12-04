#!/usr/bin/env python3
"""CA License Client / Server (lic98rmt) — CVE-2005-0581/0582/0583 version check.

Raw TCP mock of the CA licensing protocol: ASCII records "A0 <CMD> ...<EOM>".
The License Server (10202) sends its own "A0 GETCONFIG SELF 0<EOM>" to every
peer that connects; a client agent (10203) answers a GETCONFIG with a GCR
record carrying HOSTNAME<..>, OS<..>, VERSION<n x.y.z> and RMTV<..> fields
(format from the Metasploit calicclnt_getconfig notes and the iDEFENSE 03.02.05
advisory). Never parses or copies a long field: there is no overflow here.

CALIC_MODE      vuln -> VERSION 1.61.0 (affected 1.53..1.61.8)
                patched -> VERSION 1.61.9 (fixed)
CALIC_VERSION   overrides the version string (e.g. 1.52.0, 1.60, 1.61.10)
CALIC_ROLE      client (default: silent until a request) | server (greets first)
CALIC_DELAY     seconds to wait before each answer (late-reply case)
CALIC_PORT      listening port (default 10202)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("CALIC_MODE", "patched")
VERSION = os.environ.get("CALIC_VERSION") or ("1.61.0" if MODE == "vuln" else "1.61.9")
ROLE = os.environ.get("CALIC_ROLE", "client")
DELAY = float(os.environ.get("CALIC_DELAY", "0"))
PORT = int(os.environ.get("CALIC_PORT", "10202"))

GREETING = b"A0 GETCONFIG SELF 0<EOM>"


def gcr():
    return (
        "A0 GCR HOSTNAME<LICSRV01>HARDWARE<x86>LOCALE<English>IDENT1<unknown>"
        "IDENT2<unknown>IDENT3<unknown>IDENT4<unknown>OS<Windows_NT 5.0>"
        "OLFFILE<0 0 0>SERVER<%d>VERSION<3 %s>NETWORK<0.0.0.0 0 0>RMTV<1.00><EOM>"
        % (1 if ROLE == "server" else 0, VERSION)
    ).encode()


def handle(conn):
    try:
        if ROLE == "server":
            conn.sendall(GREETING)
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"<EOM>" in buf:
                rec, buf = buf.split(b"<EOM>", 1)
                rec = rec.strip()
                if DELAY:
                    time.sleep(DELAY)
                if rec.startswith(b"A0 GETCONFIG"):
                    conn.sendall(gcr())
                else:
                    conn.sendall(b"A0 ERR UNKNOWN<EOM>")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
