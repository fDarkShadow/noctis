#!/usr/bin/env python3
"""Raw TCP mock of the dormakaba Access Manager trace socket (port 4502) — CVE-2025-59098."""
import os
import socketserver
import time

VULN = os.environ.get("TRACE_MODE", "patched") == "vuln"
OTHER = os.environ.get("MODE", "") == "other"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        peer = "%s:%d" % self.client_address
        if OTHER:
            self.request.sendall(("(Info)00:00:00.000: LogServer: client %s connected\r\n" % peer).encode())
        elif VULN:
            self.request.sendall((
                "(Info)15:53:07.433: TraceSettings.TcpTracing (Port: 4502): "
                "Add new Client to Traceoutput: %s\r\n"
                "(Verbose)15:53:08.001: MockReader: Used record: CardID: 0000000000\r\n" % peer).encode())
        # fixed firmware: the connection is closed without a byte of trace
        time.sleep(1)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 4502), Handler).serve_forever()
