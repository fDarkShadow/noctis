#!/usr/bin/env python3
"""Serv-U FTP Server mock — CVE-2011-4800 ("Jail Break").

Models a Windows Serv-U FTP server whose users are locked into a home
directory. Before 11.1.0.5 a path segment written "..:" (or ":.." — the
kingcope advisory sends "..:\\:..\\..:\\..:\\...") is not caught by the
"../" filter but still climbs one directory, so RETR reaches any file of the
drive (C:\\windows\\win.ini, C:\\boot.ini).
Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed
($FTP_PASV_PORT, default 30480) so the test role can publish it 1:1.

SERVU_MODE
  vuln     "..:" / ":.." segments climb out of the home directory
           (default for Dockerfile.vuln).
  patched  every ".." form is clamped at the home directory, as in
           Serv-U 11.1.0.5+: the probed files are not found (550).
  blanket  a honeypot that answers every RETR with the same win.ini,
           whatever the name — the absent-file control must keep it clean.

SERVU_DISK         "xp" (default: C:\\windows\\win.ini), "nt" (only
                   C:\\winnt\\win.ini) or "boot" (only C:\\boot.ini) — which
                   system file exists, to exercise every probed path.
SERVU_HOME_ROOT=1  the account's home directory is the drive root C:\\ (an
                   admin account): even a fixed server serves
                   windows/win.ini, through "..:" and plain "../" alike.
SERVU_SLASH_ONLY=1 only "/" separates segments (backslashes are kept in
                   the name): the "\\" payloads miss, the "/" one hits.
SERVU_USER / SERVU_PASS  a named account; when set, anonymous is refused.
SERVU_PASV_ADDR    address announced in the 227 reply (default 10.0.0.5:
                   a NATed server — the feed ignores it).
SERVU_REPLY_DELAY  seconds before every command reply.
SERVU_PRELIM_150=1  a missing file gets "150" then "550" (preliminary reply
                   before the refusal) instead of a direct 550.
SERVU_BASE_EMPTY=1  a RETR of win.ini / boot.ini that the server would refuse
                   gets "150", an empty data connection and "226" (a file
                   served that the test cannot read).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("SERVU_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30480"))
DISK = os.environ.get("SERVU_DISK", "xp")
SLASH_ONLY = os.environ.get("SERVU_SLASH_ONLY", "") == "1"
ACCOUNT_USER = os.environ.get("SERVU_USER", "")
ACCOUNT_PASS = os.environ.get("SERVU_PASS", "")
PASV_ADDR = os.environ.get("SERVU_PASV_ADDR", "10.0.0.5")
REPLY_DELAY = float(os.environ.get("SERVU_REPLY_DELAY", "0"))
PRELIM_150 = os.environ.get("SERVU_PRELIM_150", "") == "1"
BASE_EMPTY = os.environ.get("SERVU_BASE_EMPTY", "") == "1"

VERSION = "11.1.0.5" if MODE == "patched" else "10.5"
GREETING = f"220 Serv-U FTP Server v{VERSION} ready...\r\n"

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    'multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS="Microsoft Windows Server 2003" /fastdetect\r\n'
)
README = "Welcome to the public FTP area.\r\n"

# Drive C: — the FTP home directory is C:\ftproot\public.
DRIVE = {
    "ftproot/public/readme.txt": README,
}
if DISK == "nt":
    DRIVE["winnt/win.ini"] = WIN_INI
elif DISK == "boot":
    DRIVE["boot.ini"] = BOOT_INI
else:
    DRIVE["windows/win.ini"] = WIN_INI
HOME = [] if os.environ.get("SERVU_HOME_ROOT", "") == "1" else ["ftproot", "public"]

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


def resolve(name):
    """Map an FTP path to a key of DRIVE, the way the server would."""
    parts = re.split(r"/" if SLASH_ONLY else r"[\\/]", name)
    cur = [] if name.startswith(("/", "\\")) else list(HOME)
    # "/" is the home directory (the jail), not the drive root.
    if name.startswith(("/", "\\")):
        cur = list(HOME)
    for p in parts:
        if p in ("", "."):
            continue
        if p == "..":
            # Plain "../" is filtered by every version: never above home.
            if len(cur) > len(HOME):
                cur.pop()
            continue
        if re.fullmatch(r":?\.\.:?", p):
            if MODE == "vuln":
                if cur:
                    cur.pop()
            elif len(cur) > len(HOME):
                cur.pop()
            continue
        cur.append(p.lower())
    return "/".join(cur)


def session(conn):
    f = conn.makefile("rb")

    def send(s):
        time.sleep(REPLY_DELAY)
        conn.sendall(s.encode())

    def serve_empty(name):
        data = accept_data()
        if data is None:
            send("425 Can't open data connection.\r\n")
            return
        send(f"150 Opening ASCII mode data connection for {name}.\r\n")
        data.close()
        send("226 Transfer complete. 0 bytes transferred. 0.00 KB/sec.\r\n")

    send(GREETING)
    user, authed, pasv_ready = None, False, False
    for raw in f:
        line = raw.decode("latin-1").rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
            if arg.lower() == "anonymous":
                send("331 User name okay, please send complete E-mail address as password.\r\n")
            else:
                send("331 User name okay, need password.\r\n")
        elif cmd == "PASS":
            anon_ok = not ACCOUNT_USER and (user or "").lower() == "anonymous"
            named_ok = bool(ACCOUNT_USER) and user == ACCOUNT_USER and arg == ACCOUNT_PASS
            if anon_ok or named_ok:
                authed = True
                send("230 User logged in, proceed.\r\n")
            else:
                send("530 Not logged in.\r\n")
        elif cmd == "QUIT":
            send("221 Goodbye, closing session.\r\n")
            break
        elif not authed:
            send("530 Not logged in.\r\n")
        elif cmd == "PASV":
            with _pasv_lock:
                drain_pasv()
            pasv_ready = True
            h = PASV_ADDR.replace(".", ",")
            send(f"227 Entering Passive Mode ({h},{PASV_PORT >> 8},{PASV_PORT & 255})\r\n")
        elif cmd == "RETR":
            if MODE == "blanket":
                body = WIN_INI
            else:
                body = DRIVE.get(resolve(arg))
            base = re.split(r"[\\/]", arg)[-1]
            if body is None and BASE_EMPTY and base.lower() in ("win.ini", "boot.ini"):
                serve_empty(base)
                pasv_ready = False
                continue
            if body is None:
                if PRELIM_150:
                    send(f"150 Opening ASCII mode data connection for {base}.\r\n")
                send(f"550 {base}: No such file or directory.\r\n")
                pasv_ready = False
                continue
            if not pasv_ready:
                send("425 Can't open data connection.\r\n")
                continue
            data = accept_data()
            if data is None:
                send("425 Can't open data connection.\r\n")
            else:
                send(f"150 Opening ASCII mode data connection for {base} ({len(body)} Bytes).\r\n")
                data.sendall(body.encode())
                data.close()
                send(f"226 Transfer complete. {len(body)} bytes transferred. 50.96 KB/sec.\r\n")
            pasv_ready = False
        elif cmd == "SYST":
            send("215 UNIX Type: L8\r\n")
        elif cmd in ("TYPE", "MODE", "STRU", "NOOP"):
            send(f"200 {cmd} Command successful.\r\n")
        elif cmd == "PWD":
            send('257 "/" is current directory.\r\n')
        else:
            send(f"500 '{line}': command not understood.\r\n")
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
        threading.Thread(target=lambda: _safe(session, c), daemon=True).start()


if __name__ == "__main__":
    main()
