#!/usr/bin/env python3
"""Freefloat FTP mock (raw TCP, port 21). FFF_MODE: vuln (anonymous login, CWD ../../Windows leaves the root) |
patched (CWD with ../ refused) | echo (every CWD answers 250 and PWD always names Windows -> the absent-dir
control suppresses it) | noanon (anonymous login refused) | other (greets as another server).
FFF_PORT: listen port, default 21."""
import os
import socket
import threading

MODE = os.environ.get("FFF_MODE", "patched")
PORT = int(os.environ.get("FFF_PORT", "21"))


def handle(c):
    f = c.makefile("rwb", buffering=0)
    cwd = "/"

    def say(s):
        f.write((s + "\r\n").encode())

    try:
        c.settimeout(10)
        say("220 Welcome to the other FTP server" if MODE == "other" else "220 FreeFloat Ftp Server (Version 1.00).")
        while True:
            line = f.readline().decode("latin-1").strip()
            if not line:
                break
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                say("331 Password required for %s." % arg)
            elif cmd == "PASS":
                say("530 Login incorrect." if MODE == "noanon" else "230 User logged in, proceed.")
            elif cmd == "CWD":
                if MODE == "echo":
                    say("250 CWD command successful.")
                    cwd = "/Windows"
                elif MODE == "vuln" and "../" in arg and arg.rstrip("/").endswith("Windows"):
                    cwd = "/Windows"
                    say("250 CWD command successful.")
                else:
                    say("550 Can't change directory: No such file or directory.")
            elif cmd == "PWD":
                say('257 "%s" is current directory.' % (("/Windows" if MODE == "echo" else cwd)))
            elif cmd == "QUIT":
                say("221 Goodbye.")
                break
            else:
                say("500 Unknown command.")
    except Exception:
        pass
    finally:
        c.close()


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
