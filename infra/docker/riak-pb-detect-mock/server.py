#!/usr/bin/env python3
"""Basho Riak protocol buffers detection mock (no CVE), raw TCP.

RIAK_PB_MODE
  vuln     RpbPingReq -> RpbPingResp, RpbGetServerInfoReq -> node riak@127.0.0.1, version 2.1.4
  patched  no Riak: the connection is closed without a reply
  echo     sends every request back unchanged
  partial  ping answered, server-info answered with a frame that does not name a riak node
RIAK_PB_PORT  listening port (default 8087)
"""
import os
import socketserver
import struct

MODE = os.environ.get("RIAK_PB_MODE", "patched")
PORT = int(os.environ.get("RIAK_PB_PORT", "8087"))


def frame(payload):
    return struct.pack(">I", len(payload)) + payload


def info(node=b"riak@127.0.0.1", ver=b"2.1.4"):
    return frame(b"\x08\x0a" + bytes([len(node)]) + node + b"\x12" + bytes([len(ver)]) + ver)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        while True:
            head = self.request.recv(5)
            if len(head) < 5:
                return
            if MODE == "echo":
                self.request.sendall(head)
                continue
            if MODE == "patched":
                return
            code = head[4]
            if code == 1:
                self.request.sendall(frame(b"\x02"))
            elif code == 7:
                if MODE == "vuln":
                    self.request.sendall(info())
                else:
                    self.request.sendall(info(b"node@127.0.0.1", b"1.0"))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
