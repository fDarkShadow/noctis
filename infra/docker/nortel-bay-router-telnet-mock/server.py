#!/usr/bin/env python3
<<<<<<< HEAD
"""Nortel (Bay Networks) router Telnet console mock.

BAY_MODE
  vuln     user "Manager" gets a "$" prompt without a password; other names get "Login incorrect".
  patched  every name is asked for a password.
  anyuser  not this bug: any name reaches a "$" prompt (must stay clean).
=======
"""Nortel Networks (Bay Networks) router Telnet login mock — passwordless "User" account.

NORTELBAY_MODE
  vuln     login "User" is accepted without a password and answered with the "$" prompt;
           any other login gets "Login incorrect" and a new "Login:".
  patched  every login (User included) is followed by "Password:" then "Login incorrect".
  echo     not this product: a reflector with a Bay Networks banner that answers every line with "$".
  other    not Bay Networks: a plain "Login:" service whose User account is open.
>>>>>>> origin/main
"""
import os
import socket
import threading

<<<<<<< HEAD
MODE = os.environ.get("BAY_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
=======
MODE = os.environ.get("NORTELBAY_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC, WILL, DO = 0xFF, 0xFB, 0xFD
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])


def read_line(conn):
    buf = []
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if not conn.recv(2):
                return None
            continue
        if c in (0x0A, 0x0D):
            conn.settimeout(0.05)
            try:
                conn.recv(1)
            except (socket.timeout, OSError):
                pass
            conn.settimeout(None)
            return "".join(buf)
        if c:
            buf.append(chr(c))
>>>>>>> origin/main


def handle(conn):
    try:
<<<<<<< HEAD
        conn.settimeout(10)
        conn.sendall(b"\r\n\r\nBay Networks, Inc. Router\r\n\r\nLogin: ")
        buf = b""
        while b"\n" not in buf:
            d = conn.recv(256)
            if not d:
                return
            buf += d
        user = buf.split(b"\n")[0].strip().decode("latin1")
        if MODE == "anyuser":
            conn.sendall(b"\r\nBay Networks console\r\n$ ")
        elif MODE == "vuln" and user == "Manager":
            conn.sendall(b"\r\nBay Networks console\r\n$ ")
        elif MODE == "vuln":
            conn.sendall(b"\r\nLogin incorrect\r\nLogin: ")
        else:
            conn.sendall(b"\r\nPassword: ")
        try:
            conn.recv(256)
        except Exception:
            pass
    except Exception:
=======
        name = b"Bay Networks" if MODE != "other" else b"Generic Router"
        conn.sendall(NEGOTIATION + b"\r\n" + name + b" BCC Router\r\n\r\nLogin: ")
        while True:
            line = read_line(conn)
            if line is None:
                return
            user = line.strip()
            if MODE == "echo":
                conn.sendall(b"\r\n$ ")
            elif MODE in ("vuln", "other") and user == "User":
                conn.sendall(b"\r\n$ ")
            else:
                conn.sendall(b"Password: ")
                if read_line(conn) is None:
                    return
                conn.sendall(b"\r\nLogin incorrect\r\n\r\nLogin: ")
    except OSError:
>>>>>>> origin/main
        pass
    finally:
        conn.close()


<<<<<<< HEAD
def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
=======
if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
>>>>>>> origin/main
