#!/usr/bin/env python3
"""ZTE ZXR10 router Telnet console mock — CVE-2017-10931.

Greets with "Welcome to ZXR10 ... of ZTE Corporation", asks "Username:" /
"Password:" and, once logged in, answers "?" with the "Exec commands:" listing.

ZXR10_MODE
  vuln       the hard-coded accounts log in (who:who, zte:zte, ncsh:ncsh, or ZXR10_ACCOUNTS).
  patched    the hard-coded passwords are gone: every login is refused.
  acceptall  accepts ANY password — the feed's random-password control must suppress the finding.
ZXR10_ACCOUNTS="zte:zte,..."  replaces the account list.
ZXR10_GREETING     replaces the product name in the greeting (default ZXR10); "OtherBox" gives a
                   Telnet service the product gate must skip.
ZXR10_ONE_CONNECTION=1  only the first session that sends a user name is served (control cannot run).
"""
import os
import socket
import threading

MODE = os.environ.get("ZXR10_MODE", "patched")
PRODUCT = os.environ.get("ZXR10_GREETING", "ZXR10")
ONE = os.environ.get("ZXR10_ONE_CONNECTION", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
_acc = os.environ.get("ZXR10_ACCOUNTS", "who:who,zte:zte,ncsh:ncsh")
ACCOUNTS = dict(p.split(":", 1) for p in _acc.split(",") if ":" in p)
LOCK = threading.Lock()
OWNER = []


def read_line(conn, echo=True):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0xFF:
            conn.recv(2)
            continue
        if c == 0x0A:
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    if echo:
        conn.sendall(bytes(buf) + b"\r\n")
    return buf.decode("latin-1")


def login_ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and ACCOUNTS.get(user) == password


def handle(conn):
    try:
        conn.sendall(("\r\nWelcome to %s Series Router of ZTE Corporation\r\n\r\nUsername:" % PRODUCT).encode())
        while True:
            user = read_line(conn)
            if user is None:
                return
            if ONE:
                with LOCK:
                    if OWNER and OWNER[0] is not conn:
                        return  # slot taken by an earlier session
                    OWNER[:] = [conn]
            conn.sendall(b"Password:")
            password = read_line(conn, echo=False)
            if password is None:
                return
            conn.sendall(b"\r\n")
            if login_ok(user.strip(), password.strip()):
                break
            conn.sendall(b"Authentication failed!\r\n\r\nUsername:")
        conn.sendall(b"\r\n%s>" % PRODUCT.encode())
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip()
            if cmd == "?":
                conn.sendall(b"Exec commands:\r\n  enable   Turn on privileged commands\r\n"
                             b"  exit     Exit from the EXEC\r\n  show     Show running system information\r\n")
            elif cmd:
                conn.sendall(b"%% Invalid input detected.\r\n")
            conn.sendall(b"%s>" % PRODUCT.encode())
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
