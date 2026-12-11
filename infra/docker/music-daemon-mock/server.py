#!/usr/bin/env python3
"""Music Daemon (musicd) control-port mock — CVE-2004-1740.

Line protocol on TCP 5555: greeting "Hello ...", then LOAD /<path> queues a
file, SHOWLIST prints what was queued.

MUSICD_MODE   vuln     -> LOAD reads the files of the fake file system below
                          (MUSICD_FILES: comma list, default "etc/passwd")
              patched  -> LOAD of anything outside the music directory -> "ERR"
              honeypot -> every LOAD queues a canned /etc/passwd (any path)
MUSICD_PORT   listening port (default 5555)
"""
import os
import socket
import threading

MODE = os.environ.get("MUSICD_MODE", "patched")
PORT = int(os.environ.get("MUSICD_PORT", "5555"))
FILES_ENABLED = os.environ.get("MUSICD_FILES", "etc/passwd").split(",")
FS = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": "[fonts]\n[extensions]\n[mci extensions]\n",
    "winnt/win.ini": "[fonts]\n[extensions]\n[mci extensions]\n",
}


def session(conn):
    queue = []
    buf = b""
    try:
        conn.sendall(b"Hello, this is Music Daemon 0.0.3\r\n")
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.decode(errors="replace").strip()
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "LOAD":
                    path = arg.lstrip("/")
                    if MODE == "honeypot":
                        queue.append(FS["etc/passwd"])
                    elif MODE == "vuln" and path in FILES_ENABLED and path in FS:
                        queue.append(FS[path])
                    else:
                        conn.sendall(b"ERR cannot load file\r\n")
                elif cmd == "SHOWLIST":
                    out = "".join(queue) if queue else "(empty)\n"
                    conn.sendall(out.replace("\n", "\r\n").encode())
                elif cmd == "QUIT":
                    return
                else:
                    conn.sendall(b"ERR unknown command\r\n")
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
