#!/usr/bin/env python3
"""K3s kubelet read-only port mock (CVE-2025-46599).

K3S_MODE: vuln / patched (fixed build with the port opened by the operator) / upstream (kubeadm build) /
denied (version answered, pod list refused). K3S_VERSION overrides the announced build.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("K3S_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        default = {"vuln": "v1.32.3+k3s1", "upstream": "v1.32.3", "denied": "v1.32.1+k3s1"}.get(MODE, "v1.32.4+k3s1")
        version = os.environ.get("K3S_VERSION", default)
        if self.path == "/metrics":
            self._send(200, '# TYPE kubernetes_build_info gauge\nkubernetes_build_info{compiler="gc",'
                            'git_version="%s",major="1",minor="32"} 1\n' % version, "text/plain")
        elif self.path == "/pods" and MODE != "denied":
            self._send(200, '{"kind":"PodList","apiVersion":"v1","items":[]}', "application/json")
        else:
            self._send(401, "Unauthorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
