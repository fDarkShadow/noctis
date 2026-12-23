#!/usr/bin/env python3
"""Olric cache listener of Daptin (CVE-2026-156554), RESP on TCP 5336.

DAPTIN_MODE: vuln (STATS answered without authentication, as daptin v0.13.84 does),
patched (authentication required), redis (a Redis server), other (an Olric node of another program).
"""
import os
import socketserver

MODE = os.environ.get("DAPTIN_MODE", "patched")


def bulk(text):
    return b"$%d\r\n%s\r\n" % (len(text), text)


def stats(program):
    return bulk(b'{"cmdline":["%s"],"release_version":"0.5.7","uptime_seconds":46,"runtime":null,'
                b'"member":{"name":"10.0.0.5:5336"},"partitions":{}}' % program)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            if MODE == "patched":
                reply = b"-NOAUTH Authentication required.\r\n"
            elif MODE == "redis":
                reply = b"-ERR unknown command 'STATS', with args beginning with: \r\n"
            elif b"STATS" in data:
                reply = stats(b"/usr/local/bin/daptin" if MODE == "vuln" else b"/opt/app/cache-node")
            else:
                reply = b"+PONG\r\n"
            self.request.sendall(reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 5336), Handler).serve_forever()
