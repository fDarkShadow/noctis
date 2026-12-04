#!/usr/bin/env python3
"""Schneider Electric Quantum / M340 Ethernet module FTP mock — CVE-2011-4859.

The NOE / BMX Ethernet modules run the VxWorks ftpd: greeting
"220 FTP server ready.", SYST answers "215 UNIX Type: L8 Version: VxWorks",
and the firmware has fixed accounts (pcfactory:pcfactory, sysdiag:
factorycast@schneider, USER:USER, ...). Only the control channel is modelled;
plaintext FTP on $FTP_PORT (default 21).

SCHNEIDER_MODE
  vuln       every hardcoded account logs in (default image: Dockerfile.vuln).
  patched    fixed firmware: every login is rejected with 530.
  acceptall  an ftpd without login check: ANY user / password logs in — not
             this vulnerability; the feed's random-password control must
             suppress the finding.
  generic    a non-Schneider ftpd with the same greeting that knows the
             pcfactory account but answers SYST with a plain UNIX type — the
             feed's VxWorks check must keep it clean.

SCHNEIDER_ACCOUNTS="user:pass,..."  restrict the vuln accounts (e.g. "USER:USER",
             the pair the old make_array() list never sent).
SCHNEIDER_HASHED_ONLY=1  only the four loginUserAdd() accounts (stored as
             VxWorks password hashes) work — the feed must send a password that
             hashes to them, not the hash string.
SCHNEIDER_BANNER  greeting text after "220 " (default "FTP server ready.").
SCHNEIDER_LOCK_AFTER_LOGIN=1  once a login succeeded, every later connection is
             closed at once (single-session module / rate limit) — the feed's
             control cannot run, the finding stays at QoD 75. Restart between scans.
"""
import os
import socket
import threading

MODE = os.environ.get("SCHNEIDER_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
BANNER = os.environ.get("SCHNEIDER_BANNER", "FTP server ready.")
LOCK_AFTER_LOGIN = os.environ.get("SCHNEIDER_LOCK_AFTER_LOGIN", "") == "1"

HARDCODED = [
    ("pcfactory", "pcfactory"), ("loader", "fwdownload"),
    ("ntpupdate", "ntpupdate"), ("sysdiag", "factorycast@schneider"),
    ("test", "testingpw"), ("USER", "USER"), ("USER", "USERUSER"),
    ("webserver", "webpages"), ("fdrusers", "sresurdf"),
    ("nic2212", "poiuypoiuy"), ("nimrohs2212", "qwertyqwerty"),
    ("nip2212", "fcsdfcsd"), ("ftpuser", "ftpuser"),
]
# Accounts added with loginUserAdd(): the firmware stores the VxWorks
# loginDefaultEncrypt() hash, and the ftpd hashes the received password before
# comparing — sending the hash string itself does not log in.
HASHED = {
    "noe77111_v500": "RcSyyebczS", "AUTCSE": "RybQRceeSd",
    "AUT_CSE": "cQdd9debez", "target": "RcQbRbzRyc",
}
HASHED_ONLY = os.environ.get("SCHNEIDER_HASHED_ONLY", "") == "1"


def vxworks_encrypt(pw):
    """VxWorks loginDefaultEncrypt() (passwords of 8..40 characters)."""
    if not 8 <= len(pw) <= 40:
        return None
    total = 0
    for i, c in enumerate(pw.encode("latin-1", "replace")):
        total = (total + ((c * (i + 1)) ^ (i + 1))) & 0xFFFFFFFF
    out = ""
    for ch in str((total * 31695317) & 0xFFFFFFFF):
        o = ord(ch)
        if o < ord("3"):
            o += ord("!")
        if o < ord("7"):
            o += ord("/")
        if o < ord("9"):
            o += ord("B")
        out += chr(o)
    return out


if HASHED_ONLY:
    ACCOUNTS = set()
elif os.environ.get("SCHNEIDER_ACCOUNTS"):
    ACCOUNTS = {
        tuple(p.split(":", 1))
        for p in os.environ["SCHNEIDER_ACCOUNTS"].split(",")
        if ":" in p
    }
else:
    ACCOUNTS = set(HARDCODED)

STATE = {"logged_in_once": False}


def accepts(user, pw):
    if MODE == "acceptall":
        return True
    if MODE == "vuln":
        if (user, pw) in ACCOUNTS:
            return True
        if user in HASHED and not os.environ.get("SCHNEIDER_ACCOUNTS"):
            return vxworks_encrypt(pw) == HASHED[user]
        return False
    if MODE == "generic":
        return (user, pw) == ("pcfactory", "pcfactory")
    return False


def handle(conn):
    if LOCK_AFTER_LOGIN and STATE["logged_in_once"]:
        conn.close()
        return
    conn.sendall(("220 %s\r\n" % BANNER).encode())
    f = conn.makefile("rb")
    user = None
    logged_in = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            verb, _, arg = cmd.partition(" ")
            verb = verb.upper()
            if verb == "USER":
                user = arg
                logged_in = False
                conn.sendall(b"331 Password required\r\n")
            elif verb == "PASS":
                if user is not None and accepts(user, arg):
                    logged_in = True
                    STATE["logged_in_once"] = True
                    conn.sendall(b"230 User logged in\r\n")
                else:
                    conn.sendall(b"530 Login incorrect\r\n")
            elif verb == "QUIT":
                conn.sendall(b"221 Bye...see you later\r\n")
                break
            elif not logged_in:
                conn.sendall(b"530 USER and PASS required\r\n")
            elif verb == "SYST":
                if MODE == "generic":
                    conn.sendall(b"215 UNIX Type: L8\r\n")
                else:
                    conn.sendall(b"215 UNIX Type: L8 Version: VxWorks\r\n")
            elif verb == "NOOP":
                conn.sendall(b"200 NOOP command successful\r\n")
            else:
                conn.sendall(b"502 Command not implemented\r\n")
    except OSError:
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
