#!/usr/bin/env python3
"""Chaos Mesh controller manager GraphQL control server (CVE-2025-59360 / CVE-2025-59361).

CHAOS_MODE: vuln (mutations reach a shell), patched (server disabled), noexec (the mutation
fails and only quotes the command), scoped (vulnerable, namespace-scoped install), other (an unrelated GraphQL API that echoes its request).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CHAOS_MODE", "patched")
# "scoped" is a namespace-scoped install: it cannot list namespaces.
POD = {"name": "chaos-daemon-x7k2q", "namespace": "chaos-mesh" if MODE == "scoped" else "chaos-testing"}
ECHO = re.compile(r";\s*echo NOCTIS\$\(\((\d+)\*(\d+)\)\) >&2 #")


def run(command):
    """What the daemon's /bin/sh writes to standard error for the injected command."""
    err = "iptables: No chain/target/match by that name.\n" if command.startswith("iptables") else ""
    found = ECHO.search(command)
    if found:
        err += "NOCTIS%d\n" % (int(found.group(1)) * int(found.group(2)))
    return err


def mutate(query, variables):
    if variables.get("ns") != POD["namespace"] or variables.get("n") != POD["name"]:
        return {"data": {"pod": None}, "errors": [{"message": 'pods "%s" not found' % variables.get("n")}]}
    values = [str(v) for v in variables.get("v") or []]
    if "killProcesses(" in query:
        field = "killProcesses"
        if "1" not in values:
            return {"data": {"pod": {field: None}}}
        command = "kill " + " ".join(values)
    elif "cleanIptables(" in query:
        field = "cleanIptables"
        command = "iptables -F " + (values[0] if values else "")
    else:
        return {"errors": [{"message": "Cannot query field"}]}
    full = "/usr/local/bin/nsexec -l -p /proc/4242/ns/pid -- " + command
    err = "exit status 1" if MODE == "noexec" else run(command)
    message = "error of command %s: %s" % (full, err)
    return {"errors": [{"message": message, "path": ["pod", field]}], "data": {"pod": {field: None}}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "404 page not found\n", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "patched" or self.path != "/query":
            return self.do_GET()
        if MODE == "other":
            return self._send(200, json.dumps({"errors": [{"message": "unknown request: " + raw}]}))
        try:
            request = json.loads(raw)
            query = request["query"]
        except (ValueError, KeyError, TypeError):
            return self._send(422, '{"errors":[{"message":"json body could not be decoded"}]}')
        if query.startswith("mutation"):
            return self._send(200, json.dumps(mutate(query, request.get("variables") or {}), separators=(",", ":")))
        if "component(component:DAEMON)" in query:
            if 'namespace(ns:"chaos-mesh")' in query:
                found = [POD] if POD["namespace"] == "chaos-mesh" else []
                data = {"data": {"namespace": [{"component": found}]}}
            elif MODE == "scoped":
                data = {"errors": [{"message": "namespaces is forbidden"}], "data": {"namespace": None}}
            else:
                data = {"data": {"namespace": [{"component": []}, {"component": [POD]}]}}
            return self._send(200, json.dumps(data, separators=(",", ":")))
        self._send(200, '{"errors":[{"message":"Cannot query field"}]}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
