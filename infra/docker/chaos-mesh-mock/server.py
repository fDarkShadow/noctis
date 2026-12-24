#!/usr/bin/env python3
"""Chaos Mesh ctrl server. CHAOS_MODE: vuln | nopod | patched (ctrl server off) | other"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("CHAOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def _reply(self):
        body = self._body()
        js = "application/json"
        if self.path != "/query" or MODE in ("patched", "other"):
            return self._send(404, "404 page not found\n")
        query = json.loads(body)["query"]
        if "__type" in query:
            return self._send(200, '{"data":{"__type":{"fields":[{"name":"pod"},{"name":"killProcesses"},{"name":"cleanTcs"},{"name":"cleanIptables"}]}}}', js)
        if query.startswith("{namespace"):
            comp = "null" if MODE == "nopod" else '[{"name":"chaos-controller-manager-59d9b8c558-d4l6b"}]'
            return self._send(200, '{"data":{"namespace":[{"ns":"default","component":null},{"ns":"chaos-mesh","component":%s}]}}' % comp, js)
        dev = re.search(r'devices:\["(.*)"\]', query)
        if not dev:
            return self._send(200, '{"errors":[{"message":"bad query"}]}', js)
        cmd = "tc qdisc del dev " + dev.group(1) + " root"
        err = 'Cannot find device "noctis0"\n'
        # the shell of the chaos daemon evaluates the injected arithmetic
        m = re.search(r"; echo NOCTIS\$\(\((\d+)\*(\d+)\)\)END >&2; #", cmd)
        if m:
            err += "NOCTIS%dEND\n" % (int(m.group(1)) * int(m.group(2)))
        return self._send(200, json.dumps({"errors": [{"message": "exec `%s`: error of command %s: %s" % (cmd, cmd, err), "path": ["pod", "cleanTcs"]}], "data": {"pod": {"cleanTcs": None}}}), js)

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
