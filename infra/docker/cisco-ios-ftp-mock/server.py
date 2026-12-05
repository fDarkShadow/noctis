#!/usr/bin/env python3
"""Cisco IOS FTP server mock — CVE-2007-2586.

Models the FTP server of Cisco IOS ("ftp-server enable"): greeting
"220 IOS-FTP server (version 1.00) ready." and, in vuln mode, the missing
credential check — any USER/PASS pair is accepted and the FTP root
(flash:) can be listed. Plaintext FTP on $FTP_PORT (default 21); the passive
data port is fixed ($FTP_PASV_PORT, default 30586) so the test role can
publish it 1:1.

CISCOFTP_MODE
  vuln     any user name / password is accepted (230); PASV + LIST return
           the flash: listing on the data connection (Dockerfile.vuln).
  patched  credentials are checked: no account matches, PASS gets
           "530 Login incorrect." and every other command 530.
  generic  another FTP server (different greeting) that also accepts any
           login — not Cisco IOS, so the product check keeps it clean.

CISCOFTP_GREETING=nmap  greet with the other Cisco IOS ftpd form listed in
                        nmap-service-probes ("220 Cisco (12.2) FTP server ready").
CISCOFTP_NO_PASV=1      PASV is refused (502): login accepted, no listing
                        (QoD 70 fallback).
CISCOFTP_EMPTY_ROOT=1   the FTP root is empty (QoD 70 fallback).
CISCOFTP_DEFERRED_AUTH=1  PASS always answers 230 but every later command
                        gets 530 (no access granted): must stay clean.
CISCOFTP_GREETING_DELAY seconds before the greeting.
CISCOFTP_REPLY_DELAY    seconds before every command reply.
CISCOFTP_PASV_ADDR      address announced in the 227 reply (default
                        10.0.0.1: the feed ignores it).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("CISCOFTP_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30586"))
NO_PASV = os.environ.get("CISCOFTP_NO_PASV", "") == "1"
EMPTY_ROOT = os.environ.get("CISCOFTP_EMPTY_ROOT", "") == "1"
DEFERRED_AUTH = os.environ.get("CISCOFTP_DEFERRED_AUTH", "") == "1"
PASV_ADDR = os.environ.get("CISCOFTP_PASV_ADDR", "10.0.0.1")
GREETING_DELAY = float(os.environ.get("CISCOFTP_GREETING_DELAY", "0"))
REPLY_DELAY = float(os.environ.get("CISCOFTP_REPLY_DELAY", "0"))

if MODE == "generic":
    GREETING = "220 FTP server ready.\r\n"
elif os.environ.get("CISCOFTP_GREETING", "") == "nmap":
    GREETING = "220 Cisco (12.2) FTP server ready\r\n"
else:
    GREETING = "220 IOS-FTP server (version 1.00) ready.\r\n"

LISTING = (
    "-rw-r--r--   1 0        0        14358120 Mar 01 1993 c2600-ik9o3s3-mz.123-6.bin\r\n"
    "-rw-r--r--   1 0        0            1052 Mar 01 1993 vlan.dat\r\n"
)

_pasv_lock = threading.Lock()
_pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
_pasv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_pasv_sock.bind(("0.0.0.0", PASV_PORT))
_pasv_sock.listen(8)


def drain_pasv():
    _pasv_sock.setblocking(False)
    try:
        while True:
            c, _ = _pasv_sock.accept()
            c.close()
    except (BlockingIOError, OSError):
        pass
    finally:
        _pasv_sock.setblocking(True)


def accept_data(timeout=5.0):
    _pasv_sock.settimeout(timeout)
    try:
        c, _ = _pasv_sock.accept()
        return c
    except OSError:
        return None
    finally:
        _pasv_sock.settimeout(None)


def session(conn):
    f = conn.makefile("rb")

    def send(s, greeting=False):
        time.sleep(GREETING_DELAY if greeting else REPLY_DELAY)
        conn.sendall(s.encode())

    send(GREETING, greeting=True)
    user, authed, pasv_ready = None, False, False
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user, authed = arg, False
            send(f"331 Password required for '{arg}'.\r\n")
        elif cmd == "PASS":
            if user is None:
                send("503 Login with USER first.\r\n")
            elif DEFERRED_AUTH:
                send("230 Logged in.\r\n")
            elif MODE == "patched":
                send("530 Login incorrect.\r\n")
            else:
                authed = True
                send("230 Logged in.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif not authed or DEFERRED_AUTH:
            send("530 Not logged in.\r\n")
        elif cmd == "PASV":
            if NO_PASV:
                send("502 PASV command not implemented.\r\n")
            else:
                with _pasv_lock:
                    drain_pasv()
                pasv_ready = True
                h = PASV_ADDR.replace(".", ",")
                send(f"227 Entering passive mode ({h},{PASV_PORT >> 8},{PASV_PORT & 255})\r\n")
        elif cmd in ("LIST", "NLST"):
            if not pasv_ready:
                send("425 Can't open data connection.\r\n")
                continue
            body = "" if EMPTY_ROOT else LISTING
            data = accept_data()
            if data is None:
                send("425 Can't open data connection.\r\n")
            else:
                send("150 Opening ASCII mode data connection for file list\r\n")
                data.sendall(body.encode())
                data.close()
                send("226 Transfer complete.\r\n")
            pasv_ready = False
        elif cmd == "SYST":
            send("215 UNIX Type: L8\r\n")
        elif cmd in ("TYPE", "MODE", "STRU", "NOOP"):
            send(f"200 {cmd} command okay.\r\n")
        elif cmd == "PWD":
            send('257 "flash:" is current directory.\r\n')
        else:
            send(f"502 Command '{cmd}' not implemented.\r\n")
    conn.close()


def _safe(fn, c):
    try:
        fn(c)
    except OSError:
        pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=_safe, args=(session, c), daemon=True).start()


if __name__ == "__main__":
    main()
