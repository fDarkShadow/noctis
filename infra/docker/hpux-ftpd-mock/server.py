#!/usr/bin/env python3
"""FTP control-channel mock for the HP-UX ftpd STAT glob() overflow (CVE-2001-0248).

HP-UX 10.x / 11.x legacy ftpd ran a tilde-prefixed STAT argument through glob(),
which also expands wildcards: once the home directory holds a long directory
name, `STAT ~/*` expands past the 512-byte command buffer and overflows the
stack — the forked session process dies (no reply, connection dropped) while
inetd keeps accepting new sessions.

HPFTPD_MODE
  vuln         HP-UX 11.00 banner (Version 1.1.214.4, no PHNE); anonymous login
               with a writable home; `STAT ~/*` kills the session once a long
               (>= 249 chars) directory exists.
  vuln_short   like vuln, but MKD of a 505-char name is refused ("File name too
               long") and only the 249-char name is created.
  vuln_banner  vuln banner, login refused → banner fingerprint only.
  vuln_ro      vuln banner, anonymous login ok but MKD refused (read-only) →
               banner fingerprint only.
  patched      HP-UX 11.11 banner with PHNE_23950 (the fix); `STAT ~/*` answers
               a normal 211 status listing.
  patched_banner  PHNE_29461 banner, login refused (later cumulative patch).
  slow         patched behaviour, unpatched banner, but the STAT reply comes
               $HPFTPD_DELAY s late (default 3): slow must not look crashed.
  patched_drop PHNE_23950 banner but the session is dropped on `STAT ~/*`
               (e.g. an inline IPS): a fixed banner skips the active check.
  other        ProFTPD banner; the session is dropped on `STAT ~/*` (an IPS or
               unrelated behaviour) — excluded by banner, nothing written.
Created / removed directories are logged on stdout (MKD/RMD lines), and kept in
a process-wide set so a cleanup session can remove them.
Plaintext FTP on $FTP_PORT (default 21); only the control dialogue is modelled.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("HPFTPD_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))

VULN_BANNER = "220 hpux11 FTP server (Version 1.1.214.4 Mon Feb 15 08:48:46 GMT 1999) ready."
BANNERS = {
    "patched": "220 hpux11 FTP server (Version 1.1.214.4(PHNE_23950) Thu Jun 28 10:12:01 GMT 2001) ready.",
    "patched_banner": "220 hpux11 FTP server (Version 1.1.214.4(PHNE_29461) Mon Oct 13 08:21:55 GMT 2003) ready.",
    "patched_drop": "220 hpux11 FTP server (Version 1.1.214.4(PHNE_23950) Thu Jun 28 10:12:01 GMT 2001) ready.",
    "other": "220 ProFTPD Server (ProFTPD 1.3.8b) [192.0.2.10]",
}
LOGIN_REFUSED = MODE in ("vuln_banner", "patched_banner")
VULN = MODE in ("vuln", "vuln_short", "patched_drop", "other")

DIRS = set()
LOCK = threading.Lock()


def log(msg):
    print(msg, flush=True)


def handle(conn):
    conn.sendall((BANNERS.get(MODE, VULN_BANNER) + "\r\n").encode())
    f = conn.makefile("rb")
    user = None
    logged = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            verb, _, arg = cmd.partition(" ")
            verb = verb.upper()
            if verb == "USER":
                user = arg.strip()
                conn.sendall(b"331 Guest login ok, send ident as password.\r\n")
            elif verb == "PASS":
                if not LOGIN_REFUSED and user and user.lower() in ("anonymous", "ftp"):
                    logged = True
                    conn.sendall(b"230 Guest login ok, access restrictions apply.\r\n")
                else:
                    conn.sendall(b"530 Login incorrect.\r\n")
            elif verb == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                break
            elif not logged:
                conn.sendall(b"530 Please login with USER and PASS.\r\n")
            elif verb == "PWD":
                conn.sendall(b'257 "/" is current directory.\r\n')
            elif verb == "NOOP":
                conn.sendall(b"200 NOOP command successful.\r\n")
            elif verb == "MKD":
                if MODE == "vuln_ro":
                    conn.sendall(("550 %s: Permission denied.\r\n" % arg).encode())
                elif MODE == "vuln_short" and len(arg) > 255:
                    conn.sendall(b"550 File name too long.\r\n")
                else:
                    with LOCK:
                        DIRS.add(arg)
                    log("MKD %d" % len(arg))
                    conn.sendall(('257 MKD command successful.\r\n').encode())
            elif verb == "RMD":
                with LOCK:
                    found = arg in DIRS
                    DIRS.discard(arg)
                if found:
                    log("RMD %d" % len(arg))
                    conn.sendall(b"250 RMD command successful.\r\n")
                else:
                    conn.sendall(("550 %s: No such file or directory.\r\n" % arg[:40]).encode())
            elif verb == "STAT":
                if MODE == "slow":
                    time.sleep(float(os.environ.get("HPFTPD_DELAY", "3")))
                with LOCK:
                    long_dir = any(len(d) >= 249 for d in DIRS)
                if arg.startswith("~") and "*" in arg and VULN and long_dir:
                    log("STAT overflow")
                    return  # stack smashed: session process died, no reply
                listing = "".join("drwxr-xr-x   2 ftp  guest  96 Dec  3 03:20 %s\r\n" % d
                                  for d in sorted(DIRS))
                conn.sendall(("211- status of %s:\r\n%s211 End of Status\r\n"
                              % (arg, listing)).encode())
            else:
                conn.sendall(b"502 Command not implemented.\r\n")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    log("hpux-ftpd-mock mode=%s port=%d" % (MODE, PORT))
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
