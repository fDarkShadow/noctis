#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("STOREENGINE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        route = parse_qs(u.query).get("rest_route", [""])[0]
        json = "application/json; charset=UTF-8"
        no_route = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'
        if MODE == "catchall":
            self._send(200, "[]", json)
        elif route not in ("/storeengine/v1/webhook", "/storeengine/v1/incoming-webhook") or MODE == "disabled":
            self._send(404, no_route, json)
        elif MODE == "empty":
            self._send(200, "[]", json)
        elif MODE == "vuln":
            self._send(200, '[{"id":4,"type":"storeengine_webhook","meta":{"_storeengine_webhook_delivery_url":"",'
                       '"_storeengine_webhook_secret":"LABSECRET-OUT","_storeengine_webhook_events":[]}}]', json)
        else:
            self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to view webhooks.","data":{"status":401}}', json)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
