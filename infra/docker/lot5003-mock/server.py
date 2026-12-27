#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")


def vtiger_login():
    v = "7.4.0" if VULN else "7.5.0"
    logo = "vtiger.png" if MODE != "other" else "acme.png"
    return ('<!DOCTYPE html><html><head><title>Login</title>'
            "<link type='text/css' rel='stylesheet' href='layouts/v7/lib/todc/css/bootstrap.min.css?v=%s'>"
            '</head><body><img class="img-responsive user-logo" src="layouts/v7/resources/Images/%s">'
            "</body></html>" % (v, logo))


def connect_info():
    v = "12.6" if VULN else "12.7"
    if MODE == "114":
        v = "11.4.7" if VULN else "11.4.9"
    if MODE == "other":
        return '<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/><info><version>1.0</version></info></results>'
    return ('<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/>'
            '<common locale="en" time-zone-id="85" time-zone-java-id="UTC"><cookie>breezbreezxyz</cookie>'
            "<date>2024-12-01T10:00:00.000+00:00</date><host>https://connect.example.com</host>"
            "<local-host>connect1</local-host><url>/api/xml?action=common-info</url>"
            "<version>%s</version></common></results>" % v)


def readme():
    name = "coreActivity: Activity Logging plugin for WordPress" if MODE != "other" else "Some Other Plugin"
    return "=== %s ===\nContributors: x\nStable tag: %s\nRequires at least: 5.8\n" % (name, "1.7" if VULN else "1.8.1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT == "vtiger" and self.path == "/vtigercrm/index.php?module=Users&view=Login":
            self._send(200, vtiger_login(), "text/html")
        elif PRODUCT == "connect" and self.path == "/api/xml?action=common-info":
            self._send(200, connect_info(), "text/xml")
        elif PRODUCT == "coreactivity" and self.path == "/wp-content/plugins/coreactivity/readme.txt":
            self._send(200, readme(), "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
