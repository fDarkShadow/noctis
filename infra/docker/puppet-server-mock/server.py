#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PUPPET_MODE", "patched") == "vuln"
VERSION = os.environ.get("PUPPET_VERSION") or ("8.17.0" if VULN_MODE else "8.18.0")
DENIED = os.environ.get("PUPPET_DENIED") == "1"
OTHER = os.environ.get("PUPPET_OTHER") == "1"


def service(version):
    return {"service_version": version, "service_status_version": 1, "detail_level": "info",
            "state": "running", "status": {}, "active_alerts": []}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/status/v1/services":
            self._send(404, "Not Found", "text/plain")
        elif DENIED:
            self._send(403, "Forbidden request: /status/v1/services (method :get)", "text/plain")
        elif OTHER:
            # another Trapperkeeper application (PuppetDB): same status layout, no Puppet Server services
            self._send(200, json.dumps({"puppetdb-status": service(VERSION), "status-service": service("1.5.1")},
                                       separators=(",", ":")), "application/json;charset=utf-8")
        else:
            names = ["puppet-profiler", "jruby-metrics", "ca", "master", "server"]
            doc = {n: service(VERSION) for n in names}
            doc["status-service"] = service("1.5.1")
            self._send(200, json.dumps(doc, separators=(",", ":")), "application/json;charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
