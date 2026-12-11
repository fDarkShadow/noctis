#!/usr/bin/env python3
"""pyftpd 0.8.4 FTP mock — CVE-2010-2073 (hardcoded accounts test/user/roxon).

Control channel only, plaintext FTP on $FTP_PORT (default 21).

PYFTPD_MODE
  vuln       test:test, user:user, roxon:roxon log in (default image: Dockerfile.vuln).
  patched    fixed release: every login is rejected with 530.
  acceptall  any user / password logs in — the feed's random-password control
             must suppress the finding.
PYFTPD_BANNER  greeting text after "220 " (default "pyftpd 0.8.4 ready").
PYFTPD_LOCK_AFTER_LOGIN=1  once a login succeeded, later connections are closed
             at once — the control cannot run, the finding stays at QoD 75.
"""
import os
import socket
import threading

MODE = os.environ.get("PYFTPD_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
BANNER = os.environ.get("PYFTPD_BANNER", "pyftpd 0.8.4 ready")
LOCK = os.environ.get("PYFTPD_LOCK_AFTER_LOGIN", "") == "1"
ACCOUNTS = {("test", "test"), ("user", "user"), ("roxon", "roxon")}
STATE = {"logged_in_once": False}


def accepts(user, pw):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and (user, pw) in ACCOUNTS


def handle(conn):
    if LOCK and STATE["logged_in_once"]:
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
            verb, _, arg = line.decode("utf-8", "replace").rstrip("\r\n").partition(" ")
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
                conn.sendall(b"221 Goodbye\r\n")
                break
            elif not logged_in:
                conn.sendall(b"530 Please login with USER and PASS\r\n")
            elif verb == "NOOP":
                conn.sendall(b"200 NOOP ok\r\n")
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
