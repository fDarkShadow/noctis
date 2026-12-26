#!/usr/bin/env python3
# cmd_realtime.php of the Cacti 1.3.x branch (CVE-2024-29895) under PHP register_argc_argv, where the arguments are
# the "+" separated query string. Modes: vuln (unfixed script reachable from the web), patched (commit 53e8014),
# cli_only (include/global.php refuses web requests), echo (a page reflecting the URL). Nothing is executed.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CACTI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "echo":
            return self._send(200, "<html>You asked for " + self.path + "</html>")
        if path not in ("/cacti/cmd_realtime.php",):
            return self._send(404, "Not found")
        if MODE == "cli_only":
            return self._send(200, "<br><strong>This script is only meant to run at the command line.</strong>")
        if not query.startswith("="):  # $_REQUEST guard
            return self._send(200, "FATAL: This file can only be called from the command line.\n")
        argv = query.split("+")
        if len(argv) < 4:
            return self._send(200, "No graph_id, interval, pollerid specified.\n\n"
                                   "Usage: cmd_realtime.php POLLER_ID GRAPH_ID INTERVAL\n\n")

        def num(v):
            return int(v) if v.isdigit() else 0

        if MODE != "vuln" and num(argv[1]) <= 0:
            return self._send(200, "Invalid poller_id specified.\n\n")
        if num(argv[2]) <= 0:
            return self._send(200, "Invalid graph_id specified.\n\n")
        self._send(200, "No local_graph_id found\n\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
