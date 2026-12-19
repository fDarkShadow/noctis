#!/usr/bin/env python3
"""RTSP server mock (no CVE).

RTSP_MODE
  vuln     answers "OPTIONS * RTSP/1.0" with "RTSP/1.0 200 OK" plus CSeq, Public and Server headers
  patched  accepts the connection and closes it without a reply
  other    answers with a plain HTTP "400 Bad Request" (an ordinary web server)
  echo     answers every request with a page that mentions the RTSP words in its body
"""
import os
import socket
import threading

MODE = os.environ.get("RTSP_MODE", "patched")
PORT = int(os.environ.get("RTSP_PORT", "80"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if MODE == "vuln" and data.startswith(b"OPTIONS * RTSP/1.0"):
            c.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n"
                      b"Server: NoctisCam RTSP Server 1.2\r\n\r\n")
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif MODE == "echo":
            body = b"RTSP/1.0 200 OK CSeq: 1 Server: fake"
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
