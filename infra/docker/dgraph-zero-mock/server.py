#!/usr/bin/env python3
# Mock of the Dgraph Zero HTTP port (CVE-2026-142181).
# vuln: /debug/vars lists the command line with the --security token. patched: no cmdline.
# notoken: cmdline without a token. other: another Go program exposing expvar.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DGRAPH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _admin(self):
        # CVE-2026-102748: /state and /moveTablet. vuln: the handlers run for anyone; patched: /moveTablet refuses
        # the caller and /state stays readable, as on 25.4.0 without --security.
        # trusted: 25.4.0 reached from a whitelisted or loopback address.
        if MODE == "other":
            return self._send(404, "404 page not found\n")
        if self.path == "/state":
            return self._send(200, '{"counter":"3","groups":{},"zeros":{"1":{"id":"1","leader":true}},'
                                   '"maxUID":"0","maxRaftId":"0","removed":[]}', "application/json")
        if MODE in ("vuln", "follower", "trusted"):
            message = ("This Zero server is not the leader. Re-run command on leader." if MODE == "follower"
                       else "tablet is a mandatory query parameter")
            return self._send(400, '{"errors":[{"message":"%s","extensions":{"code":"ErrorInvalidRequest"}}]}' % message)
        return self._send(401, '{"errors":[{"message":"Request is not from a whitelisted IP",'
                               '"extensions":{"code":"ErrorUnauthorized"}}]}')

    def do_GET(self):
        if self.path == "/health" and MODE != "other":
            version = "v25.3.4" if MODE in ("vuln", "follower") else "v25.4.0"
            return self._send(200, '{"instance":"zero","status":"healthy","version":"%s"}' % version,
                              "application/json; charset=utf-8")
        if self.path in ("/state", "/moveTablet"):
            return self._admin()
        if self.path != "/debug/vars":
            return self._send(404, "404 page not found\n")
        lines = []
        if MODE == "vuln":
            lines.append('"cmdline": ["dgraph","zero","--my=localhost:5080","--security","token=NoctisMockTok;"],')
        elif MODE == "notoken":
            lines.append('"cmdline": ["dgraph","zero","--my=localhost:5080"],')
        elif MODE == "other":
            lines.append('"cmdline": ["/usr/bin/exporter","zero","--security","token=abc;"],')
        if MODE != "other":
            lines.append('"dgraph_config": {},')
        lines.append('"memstats": {"Alloc":1}')
        self._send(200, "{\n" + "\n".join(lines) + "\n}\n", "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
