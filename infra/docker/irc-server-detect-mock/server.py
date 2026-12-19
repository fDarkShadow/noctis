#!/usr/bin/env python3
"""IRC server mock (TCP 6667, no CVE).

IRC_MODE
  vuln     registration welcome with "Your host is ..., running version ...", PING challenge, 351 on VERSION
  slow     sends NOTICE AUTH lines first, then PING and the welcome 1.5 s later (real ircds do lookups first)
  blocked  refuses with "ERROR :Closing Link: ..." (throttled server; still an IRC server)
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
IRC_PORT  listening port (default 6667)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("IRC_MODE", "patched")
PORT = int(os.environ.get("IRC_PORT", "6667"))
SRV = "irc.example.org"


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "patched":
            return
        if MODE == "silent":
            time.sleep(12)
            return
        buf = b""
        nick = "x"
        welcomed = False
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "other":
                conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                continue
            if MODE == "blocked":
                conn.sendall(b"ERROR :Closing Link: 127.0.0.1 (Throttled: Reconnecting too fast)\r\n")
                return
            buf += data
            for line in buf.replace(b"\r", b"").split(b"\n"):
                if line.startswith(b"NICK "):
                    nick = line[5:].decode()
                elif line.startswith(b"USER ") and not welcomed:
                    welcomed = True
                    if MODE == "slow":
                        conn.sendall(b"NOTICE AUTH :*** Looking up your hostname...\r\n")
                        time.sleep(1.5)
                    conn.sendall(b"PING :1234567\r\n")
                    conn.sendall((":%s 001 %s :Welcome to the Example IRC Network\r\n" % (SRV, nick)).encode())
                    conn.sendall((":%s 002 %s :Your host is %s, running version ircd-2.11.2p3\r\n" % (SRV, nick, SRV)).encode())
                elif line.startswith(b"VERSION"):
                    conn.sendall((":%s 351 %s ircd-2.11.2p3. %s :Example\r\n" % (SRV, nick, SRV)).encode())
                elif line.startswith(b"QUIT"):
                    return
            buf = b""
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
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
