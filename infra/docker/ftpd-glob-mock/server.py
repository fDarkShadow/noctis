#!/usr/bin/env python3
"""FTP control-channel mock for the ftpd glob heap corruption check
(CVE-2001-0249 / CVE-2001-0550).

wu-ftpd <= 2.6.1 (and the Solaris / BSD / AIX / Darwin ftpd sharing the same
glob code) did not report an error on an unterminated '~{' brace and then freed
memory holding user data. After a login (anonymous is enough), `CWD ~{` either
kills the session process outright (wu-ftpd, Solaris) or is answered with a
tell-tale reply instead of a glob error.

FTPGLOB_MODE
  vuln         banner wu-2.6.1(1); `CWD ~{` kills the session (connection
               closed, no reply) — the server keeps accepting new sessions.
  vuln_star    like vuln, but `CWD ~{` is answered normally and only
               `CWD ~*{` kills the session (crash on the second probe).
  vuln_aix     "550 Unknown user name after ~" (AIX buggy glob).
  vuln_darwin  "550 ~: No such file or directory" (Mac OS X buggy glob).
  vuln_banner  banner wu-2.6.1(1) but anonymous login refused → banner-only.
  patched      banner wu-2.6.2(1); `CWD ~{` → "550 ~{: missing '}'." (a
               glob error that contains a colon — the NASL's bare ':' test
               would flag it).
  tilde_home   ProFTPD 1.3.8b banner; `CWD ~{` answers "250 CWD command
               successful" (ProFTPD expands it to the home directory — the
               NASL's FreeBSD "250" test flags this fixed server).
  backport     banner wu-2.6.1-20 (Red Hat fixed build), login refused.
  slow         like patched, but each CWD reply comes $FTPGLOB_DELAY s late
               (default 3, past the scanner's 0.5 s read window, as on a host
               whose user lookup goes through a slow LDAP/sssd): a slow server
               must not look like a crashed session.
  ips_drop     ProFTPD banner; the session is dropped on `CWD ~{` the way an
               inline IPS (Snort rules 1377/1378) does — not this flaw.
Plaintext FTP on $FTP_PORT (default 21); only the control dialogue is modelled.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("FTPGLOB_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))

BANNERS = {
    "vuln": "220 ftp.example.com FTP server (Version wu-2.6.1(1) Wed Aug 9 05:54:50 EDT 2000) ready.",
    "vuln_star": "220 ftp.example.com FTP server (Version wu-2.6.1(1) Wed Aug 9 05:54:50 EDT 2000) ready.",
    "vuln_banner": "220 ftp.example.com FTP server (Version wu-2.6.1(1) Wed Aug 9 05:54:50 EDT 2000) ready.",
    "tilde_home": "220 ProFTPD Server (ProFTPD 1.3.8b) [192.0.2.10]",
    "ips_drop": "220 ProFTPD Server (ProFTPD 1.3.8b) [192.0.2.10]",
    "vuln_aix": "220 ftp.example.com FTP server (Version 4.1 Tue Sep 8 17:35:59 CDT 1998) ready.",
    "vuln_darwin": "220 ftp.example.com FTP server (Version 6.00) ready.",
    "backport": "220 ftp.example.com FTP server (Version wu-2.6.1-20) ready.",
}
DEFAULT_BANNER = "220 ftp.example.com FTP server (Version wu-2.6.2(1) Mon Dec 3 15:13:42 UTC 2001) ready."
LOGIN_REFUSED = MODE in ("vuln_banner", "backport")
GLOB_REPLY = {
    "tilde_home": "250 CWD command successful",
    "vuln_aix": "550 Unknown user name after ~",
    "vuln_darwin": "550 ~: No such file or directory",
}


def glob_reply(arg):
    """Reply to CWD <arg>, or None to kill the session (heap corruption)."""
    if "{" in arg and "}" not in arg and arg.startswith("~"):
        if MODE in ("vuln", "ips_drop") or (MODE == "vuln_star" and "*" in arg):
            return None
        if MODE in GLOB_REPLY:
            return GLOB_REPLY[MODE]
        return "550 %s: missing '}'." % arg
    return "550 %s: No such file or directory." % arg


def handle(conn):
    conn.sendall((BANNERS.get(MODE, DEFAULT_BANNER) + "\r\n").encode())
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
                conn.sendall(b"331 Guest login ok, send your complete e-mail address as password.\r\n")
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
            elif verb == "CWD":
                if MODE == "slow":
                    time.sleep(float(os.environ.get("FTPGLOB_DELAY", "3")))
                out = glob_reply(arg)
                if out is None:
                    return  # session process died: no reply, connection dropped
                conn.sendall((out + "\r\n").encode())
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
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
