#!/usr/bin/env python3
"""Vanna legacy Flask SQL API CVE-2024-8055: vuln (Snowflake), patched (401), other (not Snowflake)."""
import os
import json
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VANNA_SQL_MODE", "patched")
SQL = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/api/v0/get_config":
            return self._json(200, {"type": "config", "config": {"title": "Vanna", "show_training_data": True}})
        if url.path == "/api/v0/run_sql":
            if MODE == "patched":
                return self._json(401, {"type": "error", "error": "Not authorized"})
            sql = SQL.get(parse_qs(url.query).get("id", [""])[0])
            if sql is None:
                return self._json(200, {"type": "error", "error": "No sql found"})
            if MODE == "other" or "CURRENT_ACCOUNT()" not in sql:
                return self._json(200, {"type": "sql_error", "error": "Execution failed on sql '%s': no such function" % sql})
            return self._json(200, {"type": "df", "df": json.dumps([{"NOCTIS_SF": 1337 * 3}], separators=(",", ":"))})
        self._json(404, {"error": "Not found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path != "/api/v0/update_sql":
            return self._json(404, {"error": "Not found"})
        if MODE == "patched":
            return self._json(401, {"type": "error", "error": "Not authorized"})
        SQL[body["id"]] = body["sql"]
        self._json(200, {"type": "sql", "id": body["id"], "text": body["sql"]})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
