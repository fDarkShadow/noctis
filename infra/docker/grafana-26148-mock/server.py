#!/usr/bin/env python3
"""Mock Grafana 7.3.4 + Zabbix plugin — CVE-2022-26148 datasource password disclosure.

Grafana renders every datasource's `jsonData` into `window.grafanaBootData` on the
index / login page for any viewer of the org. The Zabbix datasource plugin used to
store its API password in `jsonData` (not `secureJsonData`), so the plaintext
password ends up in the HTML. The bootData layout below is copied from a real
grafana/grafana:7.3.4 + alexanderzobnin-zabbix-app 4.0.2 instance (keys sorted
the way Grafana marshals them: id, jsonData, meta, name, type, url).

GRAFANA_MODE:
  vuln       anonymous access enabled; `/` and `/login` leak jsonData.password
  vuln_auth  anonymous access disabled; `/` → 302 /login without credentials, the
             leaking page only with HTTP Basic admin:zbx-viewer-pw (a logged-in viewer)
  patched    anonymous access enabled; the password lives in secureJsonData, so only
             `secureJsonFields: {"password": true}` reaches the page (no value)
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAFANA_MODE", "patched")
BASIC_OK = "Basic " + base64.b64encode(b"admin:zbx-viewer-pw").decode()

ZABBIX_META = {
    "type": "datasource", "name": "Zabbix", "id": "alexanderzobnin-zabbix-datasource",
    "info": {"author": {"name": "Alexander Zobnin",
                        "url": "https://github.com/alexanderzobnin/grafana-zabbix"},
             "version": "4.0.2"},
    "module": "plugins/alexanderzobnin-zabbix-app/datasource-zabbix/module",
    "baseUrl": "public/plugins/alexanderzobnin-zabbix-app/datasource-zabbix",
    "signature": "valid", "backend": True, "metrics": True, "annotations": True,
}
BUILTIN_DS = {
    "-- Dashboard --": {"meta": {"type": "datasource", "name": "-- Dashboard --",
                                 "id": "dashboard", "builtIn": True},
                        "name": "-- Dashboard --", "type": "datasource"},
    "-- Grafana --": {"meta": {"type": "datasource", "name": "-- Grafana --",
                               "id": "grafana", "builtIn": True},
                      "name": "-- Grafana --", "type": "datasource"},
}


def zabbix_ds(leak):
    json_data = {"trends": True, "username": "Admin"}
    ds = {"id": 1, "jsonData": json_data, "meta": ZABBIX_META, "name": "Zabbix Prod",
          "type": "alexanderzobnin-zabbix-datasource", "url": "/api/datasources/proxy/1"}
    if leak:
        json_data["password"] = "Zbx-Pr0d-S3cret!"
    else:
        ds["secureJsonFields"] = {"password": True}
    return ds


def page(with_datasources, leak):
    datasources = dict(BUILTIN_DS)
    if with_datasources:
        datasources["Zabbix Prod"] = zabbix_ds(leak)
    boot = {"user": {"isSignedIn": with_datasources, "login": "", "orgId": 1},
            "settings": {"datasources": datasources, "defaultDatasource": "Zabbix Prod",
                         "buildInfo": {"version": "7.3.4", "commit": "14c494085e"},
                         "appSubUrl": ""},
            "navTree": []}
    body = ("<!DOCTYPE html><html lang=\"en\"><head><title>Grafana</title></head><body>"
            "<grafana-app class=\"app-grafana\"></grafana-app><script>\n"
            "window.grafanaBootData = " + json.dumps(boot, separators=(",", ":")) +
            ";\n</script></body></html>")
    return body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path not in ("/", "/login"):
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "vuln_auth":
            if self.headers.get("Authorization") == BASIC_OK:
                self._send(200, page(True, True))
            elif path == "/":
                self._send(302, "<a href=\"/login\">Found</a>.",
                           headers={"Location": "/login"})
            else:
                self._send(200, page(False, False))
            return
        self._send(200, page(True, MODE == "vuln"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
