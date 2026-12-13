#!/usr/bin/env python3
"""Fake ident mock on TCP 113 (plain socket server, no HTTP). SPY_MODE: vuln (worm: any line answered
'... : USERID : UNIX : spybot') | patched (real identd: 'ERROR : INVALID-PORT') | echo (answers '<line> : USERID :
UNIX : root' -> caught by the GET-echo rule) | echo_other (fixed USERID reply to GET, echo for any other
line -> only the token control catches it). SPY_PORT: listen port, default 113."""
import os
import socket
import threading

MODE = os.environ.get("SPY_MODE", "patched")
PORT = int(os.environ.get("SPY_PORT", "113"))


def handle(c):
    try:
        c.settimeout(5)
        line = c.recv(1024).decode("latin-1").strip()
        if MODE == "vuln":
            out = "0 , 0 : USERID : UNIX : spybot\r\n"
        elif MODE == "echo":
            out = "%s : USERID : UNIX : root\r\n" % line
        elif MODE == "echo_other":
            out = "0 , 0 : USERID : UNIX : x\r\n" if line == "GET" else "%s : USERID : UNIX : root\r\n" % line
        else:
            out = "0 , 0 : ERROR : INVALID-PORT\r\n"
        c.sendall(out.encode())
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
