#!/usr/bin/env python3
"""Capgo mock: global_stats exposure (CVE-2026-56238), get_orgs_v7 (CVE-2026-56279) and the channel_self app oracle
(CVE-2026-56323).

CAPGO_MODE
  vuln      the anon key reads a global_stats row
  patched   permission denied for the anon role
  empty     the table answers an empty list
  catchall  every path answers the same page
  rpc_any   every RPC call, existing or not, answers an empty list
  current   database functions: later schema, is_trial_org answers 0 (CVE-2026-56214 fixed)
The vuln and patched modes also serve the is_trial_org and get_org_members functions (CVE-2026-56214, CVE-2026-56253).
"""
import os
import json
from urllib.parse import urlsplit

KEY = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.noctis-mock-public-key"
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAPGO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "<html>Capgo</html>")
        elif u.path == "/functions/v1/channel_self":
            if MODE == "vuln":
                self._send(200, '{"error":"app_not_found","message":"App not found"}', "application/json")
            else:
                self._send(429, '{"error":"on_premise_app","message":"On-premise app detected"}', "application/json")
        elif u.path == "/functions/v1/private/config":
            self._send(200, json.dumps({"supaHost": "https://db.example.test", "supbaseId": "db", "supaKey": KEY}), "application/json")
        elif u.path == "/rest/v1/global_stats":
            if self.headers.get("apikey") != KEY:
                self._send(401, '{"message":"No API key found in request"}', "application/json")
            elif MODE == "vuln":
                self._send(200, '[{"date_id":"2026-12-01","apps":12}]', "application/json")
            elif MODE == "empty":
                self._send(200, "[]", "application/json")
            else:
                self._send(401, '{"code":"42501","message":"permission denied for table global_stats"}', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._body()
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "<html>Capgo</html>")
        elif u.path == "/rest/v1/rpc/get_orgs_v7" or MODE == "rpc_any":
            if self.headers.get("apikey") != KEY:
                self._send(401, '{"message":"No API key found in request"}', "application/json")
            elif MODE in ("vuln", "rpc_any"):
                self._send(200, "[]", "application/json")
            else:
                self._send(401, '{"code":"42501","message":"permission denied for function get_orgs_v7"}', "application/json")
        elif u.path not in ("/rest/v1/rpc/is_trial_org", "/rest/v1/rpc/get_org_members"):
            self._send(404, "Not found")
        elif self.headers.get("apikey") != KEY:
            self._send(401, '{"message":"No API key found in request"}', "application/json")
        elif MODE == "vuln":
            self._send(200, "null" if u.path.endswith("is_trial_org") else "[]", "application/json")
        elif MODE == "current" and u.path.endswith("is_trial_org"):
            self._send(200, "0", "application/json")
        elif u.path.endswith("is_trial_org"):
            self._send(401, '{"code":"42501","message":"permission denied for function is_trial_org"}', "application/json")
        else:
            self._send(400, '{"code":"P0001","message":"NO_RIGHTS"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
