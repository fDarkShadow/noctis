#!/usr/bin/env python3
"""UnrealIRCd 3.2.8.1 IRC mock for CVE-2010-2075 (trojaned source tarball).

The Unreal3.2.8.1.tar.gz served from the official mirrors between November
2009 and June 2010 carried a backdoor in s_bsd.c read_packet():

    length = recv(cptr->fd, readbuf, sizeof(readbuf), 0);
    ...
    #ifdef DEBUGMODE3
        if (!memcmp(readbuf, DEBUGMODE3_INFO, 2))   /* "AB" */
            DEBUG3_LOG(readbuf);                     /* -> system(readbuf) */
    #endif

so any packet starting with "AB" is handed to system() before the client is
even registered. readbuf is a static buffer that recv() never NUL-terminates:
whatever an earlier, longer packet left after the new bytes is passed to the
shell too. ircd is a single-threaded select() loop, so the whole server stalls
while the command runs.

vuln:    reproduces that read_packet(): one select() loop, a static 8 KiB
         readbuf, /bin/sh -c on the buffer up to its first NUL, then the usual
         IRC parsing (unregistered unknown command -> 451).
patched: the clean 3.2.8.1 tarball (md5 7b741e94...): no system() call.
tarpit:  a clean server that answers every line 7 s late (lag / flood
         throttling). Must produce no finding: the feed's control line is slow
         too.

AUTH_DELAY=<s> (any mode): read nothing from a new client for <s> seconds,
like Unreal while its ident (port 113) / DNS lookups for the client are still
running — e.g. a scanner whose port 113 silently drops packets.
"""
import os
import selectors
import socket
import subprocess
import time

MODE = os.environ.get("UNREAL_MODE", "patched")
PORT = int(os.environ.get("IRC_PORT", "6667"))
AUTH_DELAY = float(os.environ.get("AUTH_DELAY", "0"))
ME = "irc.noctis-mock.net"

READBUF = bytearray(8192)  # static, shared by every client, never NUL-terminated
sel = selectors.DefaultSelector()
inbuf = {}
pending = []  # (ready_at, conn): clients whose ident / DNS lookup is "running"


def send(conn, text):
    try:
        conn.sendall(text.encode())
    except OSError:
        pass


def on_accept(srv):
    conn, _ = srv.accept()
    inbuf[conn] = b""
    send(conn, f":{ME} NOTICE AUTH :*** Looking up your hostname...\r\n"
               f":{ME} NOTICE AUTH :*** Checking ident...\r\n")
    if AUTH_DELAY > 0:
        pending.append((time.time() + AUTH_DELAY, conn))
    else:
        auth_done(conn)


def auth_done(conn):
    send(conn, f":{ME} NOTICE AUTH :*** No ident response; username prefixed with ~\r\n"
               f":{ME} NOTICE AUTH :*** Couldn't resolve your hostname; using your IP address instead\r\n")
    sel.register(conn, selectors.EVENT_READ, on_read)


def close(conn):
    sel.unregister(conn)
    inbuf.pop(conn, None)
    conn.close()


def parse_line(conn, line):
    parts = line.split(" ", 1)
    cmd = parts[0]
    if not cmd:
        return
    up = cmd.upper()
    if up == "QUIT":
        send(conn, "ERROR :Closing Link: [127.0.0.1] (Client Quit)\r\n")
        close(conn)
        return
    if up in ("NICK", "USER", "PONG", "PASS", "CAP"):
        return  # registration is never completed in this mock
    if up == "NOTICE":
        return
    send(conn, f":{ME} 451 {cmd} :You have not registered\r\n")


def on_read(conn):
    try:
        data = conn.recv(len(READBUF))
    except OSError:
        data = b""
    if not data:
        close(conn)
        return
    READBUF[:len(data)] = data  # recv() into the static buffer
    if MODE == "vuln" and READBUF[:2] == b"AB":
        cmd = bytes(READBUF).split(b"\0", 1)[0]
        try:
            # system(readbuf): blocks the whole select() loop until it returns.
            subprocess.run(["/bin/sh", "-c", cmd], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=60)
        except Exception:
            pass
    if MODE == "tarpit":
        time.sleep(7)
    buf = inbuf.get(conn, b"") + data
    while b"\n" in buf:
        raw, buf = buf.split(b"\n", 1)
        parse_line(conn, raw.decode("utf-8", "replace").rstrip("\r"))
        if conn not in inbuf:
            return
    inbuf[conn] = buf


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    sel.register(srv, selectors.EVENT_READ, on_accept)
    while True:
        now = time.time()
        for item in [p for p in pending if p[0] <= now]:
            pending.remove(item)
            auth_done(item[1])
        for key, _ in sel.select(timeout=0.2):
            key.data(key.fileobj)


if __name__ == "__main__":
    main()
