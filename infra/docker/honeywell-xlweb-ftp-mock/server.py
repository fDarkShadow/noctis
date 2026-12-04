#!/usr/bin/env python3
"""Honeywell Excel Web (XLWEB) controller FTP mock — CVE-2015-0984.

Models the GNU inetutils 1.3b ftpd of the XL1000C* controllers: multi-line
"Welcome to the embedded ftp server" greeting, built-in account
xwadmin / kisrum1!, home /home/xwadmin, passive mode only (inetutils 1.3b has
no EPSV). Plaintext FTP on $FTP_PORT (default 21); the passive data port is
fixed ($FTP_PASV_PORT, default 30210) so the test role can publish it 1:1.

XLWEB_MODE
  vuln     paths are resolved without confinement: RETR ../../../../etc/passwd
           returns the controller's /etc/passwd (default for Dockerfile.vuln).
  patched  firmware 2.04.01: a path with ".." is refused with 550.
  blanket  honeypot-like: every RETR returns the passwd file, even an absent
           one — the feed's absent-file control must suppress the finding.
  generic  a plain Linux ftpd with the same traversal but no xwadmin account
           in /etc/passwd — the feed's xwadmin check keeps it clean.

XLWEB_PASSWORD     xwadmin password (default kisrum1!; set another one to
                   model a controller whose default password was changed).
XLWEB_ROOT_HASH=1  root's crypt hash sits in /etc/passwd (redaction check).
XLWEB_NO_PASV=1    PASV is refused and EPSV answers (feed's EPSV fallback).
XLWEB_ONE_TRANSFER=1  after the first transfer every PASV/EPSV gets 425, so
                   the feed's control cannot run (finding at QoD 70).
XLWEB_GREETING_DELAY  seconds before the greeting (reverse-DNS lookup of
                   the client with an unreachable resolver).
XLWEB_REPLY_DELAY  seconds before every command reply (slow controller).
XLWEB_PASV_ADDR    address announced in the 227 reply (default 10.0.0.5: a
                   NATed controller — the feed must ignore it).
"""
import os
import posixpath
import socket
import threading
import time

MODE = os.environ.get("XLWEB_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30210"))
PASSWORD = os.environ.get("XLWEB_PASSWORD", "kisrum1!")
ROOT_HASH = os.environ.get("XLWEB_ROOT_HASH", "") == "1"
NO_PASV = os.environ.get("XLWEB_NO_PASV", "") == "1"
ONE_TRANSFER = os.environ.get("XLWEB_ONE_TRANSFER", "") == "1"
PASV_ADDR = os.environ.get("XLWEB_PASV_ADDR", "10.0.0.5")
GREETING_DELAY = float(os.environ.get("XLWEB_GREETING_DELAY", "0"))
REPLY_DELAY = float(os.environ.get("XLWEB_REPLY_DELAY", "0"))

GREETING = (
    "220- ###################################################\r\n"
    "220- #                                                 #\r\n"
    "220- #         Welcome to the embedded ftp server      #\r\n"
    "220- #                                                 #\r\n"
    "220- ###################################################\r\n"
    "220 xlweb FTP server (GNU inetutils 1.3b) ready.\r\n"
)

ROOT_PW = "$1$Xw7rT2bQ$Zk3vY0pLmN8qR5sT1uV9w." if ROOT_HASH else "x"
XLWEB_PASSWD = (
    f"root:{ROOT_PW}:0:0:Super-User:/root:/bin/sh\n"
    "xwadmin:x:501:101:ExcelWeb-Administrator:/home/xwadmin:/bin/sh\n"
    "modem:x:502:102:Modem-User:/dev/null:/bin/false\n"
    "uucp:x:503:103:Unix-to-Unix CoPy system:/dev/null:/bin/false\n"
    "sshd:x:65535:65534:SSH-Deamon:/dev/null:/bin/false\n"
    "xwtrend:x:504:504:ftp-user:/tmp/xwtrend\n"
)
GENERIC_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "ftp:x:107:65534::/srv/ftp:/usr/sbin/nologin\n"
    "operator:x:1000:1000:Operator:/home/operator:/bin/bash\n"
)
FILES = {
    "/etc/passwd": GENERIC_PASSWD if MODE == "generic" else XLWEB_PASSWD,
    "/home/xwadmin/readme.txt": "Excel Web controller\n",
}
HOME = "/home/xwadmin"
USER = "operator" if MODE == "generic" else "xwadmin"

# One shared passive listener; a session drains stale connections on PASV.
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


def lookup(path):
    """Return file content or None; 'denied' when the patched firmware refuses."""
    if MODE == "patched" and ".." in path.split("/"):
        return "denied"
    full = posixpath.normpath(posixpath.join(HOME, path))
    if MODE == "blanket":
        return FILES["/etc/passwd"]
    return FILES.get(full)


def session(conn):
    f = conn.makefile("rb")
    def send(s, greeting=False):
        time.sleep(GREETING_DELAY if greeting else REPLY_DELAY)
        conn.sendall(s.encode())

    send(GREETING, greeting=True)
    user, authed, pasv_ready, transfers = None, False, False, 0
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
            send(f"331 Password required for {arg}.\r\n")
        elif cmd == "PASS":
            if user == USER and arg == PASSWORD:
                authed = True
                send(f"230 User {user} logged in.\r\n")
            else:
                send("530 Login incorrect.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye.\r\n")
            break
        elif not authed:
            send("530 Please login with USER and PASS.\r\n")
        elif cmd in ("PASV", "EPSV"):
            if (cmd == "PASV" and NO_PASV) or (cmd == "EPSV" and not NO_PASV):
                send(f"500 '{cmd}': command not understood.\r\n")
            elif ONE_TRANSFER and transfers > 0:
                send("425 Can't open passive connection: Address already in use.\r\n")
            else:
                with _pasv_lock:
                    drain_pasv()
                pasv_ready = True
                if cmd == "PASV":
                    h = PASV_ADDR.replace(".", ",")
                    send(f"227 Entering Passive Mode ({h},{PASV_PORT >> 8},{PASV_PORT & 255})\r\n")
                else:
                    send(f"229 Entering Extended Passive Mode (|||{PASV_PORT}|)\r\n")
        elif cmd == "RETR":
            content = lookup(arg)
            if content == "denied":
                send(f"550 {arg}: Permission denied.\r\n")
            elif content is None:
                send(f"550 {arg}: No such file or directory.\r\n")
            elif not pasv_ready:
                send("425 Can't build data connection: Connection refused.\r\n")
            else:
                data = accept_data()
                if data is None:
                    send("425 Can't build data connection: Connection timed out.\r\n")
                else:
                    body = content.replace("\n", "\r\n").encode()
                    send(f"150 Opening ASCII mode data connection for '{arg}' ({len(content)} bytes).\r\n")
                    data.sendall(body)
                    data.close()
                    transfers += 1
                    send("226 Transfer complete.\r\n")
            pasv_ready = False
        elif cmd == "SYST":
            send("215 UNIX Type: L8 Version: Linux\r\n")
        elif cmd in ("TYPE", "MODE", "STRU"):
            send(f"200 {cmd} command successful.\r\n")
        elif cmd == "PWD":
            send(f'257 "{HOME}" is current directory.\r\n')
        elif cmd == "NOOP":
            send("200 NOOP command successful.\r\n")
        else:
            send(f"500 '{line}': command not understood.\r\n")
    conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=lambda: _safe(session, c), daemon=True).start()


def _safe(fn, c):
    try:
        fn(c)
    except OSError:
        pass


if __name__ == "__main__":
    main()
