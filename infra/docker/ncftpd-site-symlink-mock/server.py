#!/usr/bin/env python3
"""NcFTPd mock whose SITE SYMLINK lets an authenticated user read arbitrary files (no CVE).

NCF_MODE:
  vuln     login scanner/s3cret works; MKD creates a directory, SITE SYMLINK <file> <dir>/.message links it and CWD
           <dir> then prints the linked file as the directory message (250- lines); DELE / RMD clean up.
  patched  login works, MKD works, SITE SYMLINK is refused (550).
  blanket  honeypot: every CWD prints the passwd file, whatever the directory.
NCF_USER / NCF_PASS: the accepted account (default scanner / s3cret). FTP_PORT: listening port (default 21).
"""
import os
import socket
import threading

MODE = os.environ.get("NCF_MODE", "patched")
USER = os.environ.get("NCF_USER", "scanner")
PASS = os.environ.get("NCF_PASS", "s3cret")
PORT = int(os.environ.get("FTP_PORT", "21"))
PASSWD = ["root:x:0:0:root:/root:/bin/bash", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
          "scanner:x:1000:1000::/home/scanner:/bin/sh"]


def handle(conn):
    f = conn.makefile("rb")
    dirs = {}
    user_ok = False
    logged = False

    def say(s):
        conn.sendall(s.encode() + b"\r\n")

    try:
        say("220 NcFTPd Server (licensed copy) ready.")
        while True:
            line = f.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").strip()
            cmd, _, arg = text.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user_ok = arg == USER
                say("331 User %s, password please." % arg)
            elif cmd == "PASS":
                logged = user_ok and arg == PASS
                say("230 Logged in." if logged else "530 Login incorrect.")
            elif not logged and cmd != "QUIT":
                say("530 Please login with USER and PASS.")
            elif cmd == "MKD":
                dirs[arg] = None
                say('257 "/%s" directory created.' % arg)
            elif cmd == "SITE":
                sub = arg.split()
                if sub and sub[0].upper() == "SYMLINK" and len(sub) == 3 and MODE != "patched":
                    target, link = sub[1], sub[2]
                    d = link.rsplit("/", 1)[0]
                    if d in dirs and link.endswith("/.message"):
                        dirs[d] = target
                        say("250 Symlinked.")
                    else:
                        say("550 No such directory.")
                else:
                    say("550 Not allowed.")
            elif cmd == "CWD":
                if MODE == "blanket" or (MODE == "vuln" and dirs.get(arg) == "/etc/passwd"):
                    for ln in PASSWD:
                        say("250-" + ln)
                    say("250 CWD command successful.")
                elif arg in dirs:
                    say("250 CWD command successful.")
                else:
                    say("550 %s: No such file or directory." % arg)
            elif cmd == "DELE":
                d = arg.rsplit("/", 1)[0]
                if d in dirs:
                    dirs[d] = None
                    say("250 DELE command successful.")
                else:
                    say("550 No such file.")
            elif cmd == "RMD":
                if arg in dirs:
                    del dirs[arg]
                    say("250 RMD command successful.")
                else:
                    say("550 No such directory.")
            elif cmd == "QUIT":
                say("221 Goodbye.")
                break
            else:
                say("502 Command not implemented.")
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
