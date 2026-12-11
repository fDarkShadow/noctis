#!/usr/bin/env python3
"""NiteServer FTP mock — CVE-2003-1349 (CWD above the FTP root).

Raw FTP control channel (no HTTP/HTTPS). Virtual drive: the FTP root is
C:/NITE/FTP, the login directory; directories C:/, C:/NITE, C:/NITE/FTP,
C:/NITE/FTP/pub exist. PWD shows paths relative to the FTP root ("/" at the
root); a directory above the root is shown as its drive path ("C:/NITE", "C:/").

NITE_MODE     vuln    -> CWD resolves ".." above the FTP root (backslashes are
                         accepted as separators), so "CWD \\..\\..\\..\\..\\.."
                         and "CWD /../" leave the root.
              patched -> ".." above the root is clamped to the root (default).
NITE_LOGIN    "any" (default) accepts any USER/PASS; "none" answers 530.
NITE_PWD      "abs" -> PWD always shows the full drive path (C:/NITE/FTP at the
                       root), as servers that do not hide the root do.
NITE_GREETING replaces the 220 line.
FTP_PORT      listening port (default 21).
"""
import os
import socket
import threading

MODE = os.environ.get("NITE_MODE", "patched")
LOGIN = os.environ.get("NITE_LOGIN", "any") == "any"
ABS = os.environ.get("NITE_PWD", "") == "abs"
PORT = int(os.environ.get("FTP_PORT", "21"))
GREETING = os.environ.get("NITE_GREETING", "220 NiteServer FTP ready") + "\r\n"
ROOT = ["C:", "NITE", "FTP"]
DIRS = {("C:",), ("C:", "NITE"), ("C:", "NITE", "FTP"), ("C:", "NITE", "FTP", "pub")}


def resolve(cwd, arg):
    arg = arg.replace("\\", "/")
    parts = list(ROOT) if arg.startswith("/") else list(cwd)
    for c in arg.split("/"):
        if c in ("", "."):
            continue
        if c == "..":
            if len(parts) > (1 if MODE == "vuln" else len(ROOT)):
                parts.pop()
        else:
            parts.append(c)
    return tuple(parts)


def display(parts):
    if not ABS and parts[:len(ROOT)] == tuple(ROOT):
        return "/" + "/".join(parts[len(ROOT):])
    return "/".join(parts) + ("/" if len(parts) == 1 else "")


def session(conn):
    cwd = tuple(ROOT)
    user = logged = False
    try:
        conn.sendall(GREETING.encode())
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                parts = raw.strip().decode("latin-1").split(" ", 1)
                cmd, arg = parts[0].upper(), (parts[1] if len(parts) > 1 else "")
                if cmd == "QUIT":
                    conn.sendall(b"221 Bye\r\n")
                    return
                if cmd == "USER":
                    user = True
                    out = "331 Password required\r\n"
                elif cmd == "PASS":
                    logged = LOGIN and user
                    out = "230 User logged in\r\n" if logged else "530 Login incorrect\r\n"
                elif not logged:
                    out = "530 Please login with USER and PASS\r\n"
                elif cmd == "PWD":
                    out = '257 "%s" is current directory\r\n' % display(cwd)
                elif cmd == "CWD":
                    path = resolve(cwd, arg) if arg else cwd
                    if path in DIRS:
                        cwd = path
                        out = "250 Directory changed\r\n"
                    else:
                        out = "550 No such directory\r\n"
                else:
                    out = "502 Command not implemented\r\n"
                conn.sendall(out.encode())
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
        threading.Thread(target=session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
