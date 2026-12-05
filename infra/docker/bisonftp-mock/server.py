#!/usr/bin/env python3
"""BisonWare BisonFTP Server mock — CVE-2015-7602 (RETR directory traversal).

Models a Windows BisonFTP 3.5 server whose users are locked into a home
directory C:\\ftproot\\public. BisonFTP does not strip "../" from a RETR
file name, so "../../../windows/win.ini" (the NVT's form) or "..//" repeated
(the Metasploit module's form) reaches any file of the drive.
Plaintext FTP on $FTP_PORT (default 21); the passive data port is fixed
($FTP_PASV_PORT, default 30760) so the test role can publish it 1:1.

BISON_MODE
  vuln     ".." segments climb out of the home directory (default for
           Dockerfile.vuln).
  patched  a server that clamps ".." at the home directory, as any sane FTP
           server does (BisonFTP was never fixed): the probed files are not
           found (550).
  blanket  a honeypot that answers every RETR with the same win.ini,
           whatever the name — the absent-file control must keep it clean.

BISON_DISK         "xp" (default: C:\\windows\\win.ini), "nt" (only
                   C:\\winnt\\win.ini) or "boot" (only C:\\boot.ini).
BISON_DEEP_HOME=1  the home directory is five levels deep: the NVT's three
                   "../" stay inside, the deeper "..//" form escapes.
BISON_DOUBLE_SLASH_ONLY=1  "../" is clamped, only "..//" (an empty segment
                   after "..") climbs out — the Metasploit form.
BISON_HOME_ROOT=1  the account's home directory is the drive root C:\\: any
                   server serves windows/win.ini there, traversal or not.
BISON_GREETING     "bison" (default, the real BisonFTP 3.5 multi-line
                   greeting) or "other" (another product's greeting).
BISON_USER / BISON_PASS  a named account; when set, anonymous is refused.
BISON_PASV_ADDR    address announced in the 227 reply (default 10.0.0.5:
                   a NATed server — the feed ignores it).
BISON_REPLY_DELAY  seconds before every reply (greeting included).
BISON_PRELIM_150=1  a missing file gets "150" then "550" (preliminary reply
                   before the refusal) instead of a direct 550.
BISON_BASE_EMPTY=1  a RETR of win.ini / boot.ini that the server would refuse
                   gets "150", an empty data connection and "226" (a file
                   served that the test cannot read).
BISON_GREETING_PAUSE  seconds between the first greeting line and the rest
                   (a greeting read before its final "220 " line).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("BISON_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASV_PORT = int(os.environ.get("FTP_PASV_PORT", "30760"))
DISK = os.environ.get("BISON_DISK", "xp")
DEEP_HOME = os.environ.get("BISON_DEEP_HOME", "") == "1"
DOUBLE_SLASH_ONLY = os.environ.get("BISON_DOUBLE_SLASH_ONLY", "") == "1"
GREETING_KIND = os.environ.get("BISON_GREETING", "bison")
ACCOUNT_USER = os.environ.get("BISON_USER", "")
ACCOUNT_PASS = os.environ.get("BISON_PASS", "")
PASV_ADDR = os.environ.get("BISON_PASV_ADDR", "10.0.0.5")
REPLY_DELAY = float(os.environ.get("BISON_REPLY_DELAY", "0"))
PRELIM_150 = os.environ.get("BISON_PRELIM_150", "") == "1"
BASE_EMPTY = os.environ.get("BISON_BASE_EMPTY", "") == "1"
GREETING_PAUSE = float(os.environ.get("BISON_GREETING_PAUSE", "0"))

if GREETING_KIND == "other":
    GREETING = "220 Microsoft FTP Service\r\n"
else:
    # nmap-service-probes: ^220-This site is running the BisonWare BisonFTP
    # server product V([\d.]+)\r\n
    GREETING = (
        "220-This site is running the BisonWare BisonFTP server product V3.5\r\n"
        "220-\r\n"
        "220 Welcome\r\n"
    )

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
}
if DISK == "nt":
    DRIVE["winnt/win.ini"] = WIN_INI
elif DISK == "boot":
    DRIVE["boot.ini"] = BOOT_INI
else:
    DRIVE["windows/win.ini"] = WIN_INI
if os.environ.get("BISON_HOME_ROOT", "") == "1":
    HOME = []
elif DEEP_HOME:
    HOME = ["data", "ftp", "sites", "default", "public"]
else:
    HOME = ["ftproot", "public"]
DRIVE["/".join(HOME + ["readme.txt"])] = README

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
    parts = re.split(r"[\\/]", name)
    # "/" is the home directory (the jail), not the drive root.
    cur = list(HOME)
    for i, p in enumerate(parts):
        if p in ("", "."):
            continue
        if p == "..":
            nxt_empty = i + 1 < len(parts) and parts[i + 1] == ""
            escapes = MODE == "vuln" and (nxt_empty or not DOUBLE_SLASH_ONLY)
            if escapes:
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

    first, _, more = GREETING.partition("\r\n")
    if GREETING_PAUSE and more:
        send(first + "\r\n")
        time.sleep(GREETING_PAUSE)
        conn.sendall(more.encode())
    else:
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
