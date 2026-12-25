#!/usr/bin/env python3
"""ComSndFTP greeting mock.

FTP_MODE:   vuln (ComSndFTP greeting, GBK) or patched (another server).
FTP_BANNER: "utf8" sends the same Chinese words UTF-8 encoded, as another server would.
"""
import os
import socketserver

PORT = int(os.environ.get("FTP_PORT", "21"))
WELCOME = "欢迎光临FTP服务器!"


def greeting():
    if os.environ.get("FTP_BANNER") == "utf8":
        return b"220 " + WELCOME.encode("utf-8") + b"\r\n"
    if os.environ.get("FTP_MODE") == "vuln":
        return b"220 " + WELCOME.encode("gbk") + b"\r\n"
    return b"220 ProFTPD Server ready.\r\n"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(greeting())
        self.request.settimeout(5)
        try:
            while self.request.recv(1024):
                self.request.sendall(b"221 Bye\r\n")
                break
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
