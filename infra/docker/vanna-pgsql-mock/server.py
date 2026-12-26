#!/usr/bin/env python3
"""Vanna Flask API on PostgreSQL (CVE-2024-5753), replies as vanna 0.3.4 and 2.0.2.

VANNA_PG_MODE:
  vuln      update_sql then run_sql execute the statement
  patched   update_sql is not available
  echo      run_sql repeats the stored statement without running it
"""
import json, os, re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("VANNA_PG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    cache = {}

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/api/v0/get_config":
            return self._send(200, json.dumps({"config": {"show_training_data": True, "sql": True}, "type": "config"}))
        if url.path == "/api/v0/run_sql":
            qid = parse_qs(url.query).get("id", [""])[0]
            sql = Handler.cache.get(qid)
            if sql is None:
                return self._send(200, '{"error":"No sql found","type":"error"}')
            m = re.match(r"SELECT (\d+) \* (\d+) \+ current_setting", sql)
            if MODE == "vuln" and m:
                df = json.dumps([{"noctis_pg": int(m.group(1)) * int(m.group(2))}], separators=(",", ":"))
                return self._send(200, json.dumps({"df": df, "id": qid, "type": "df"}))
            return self._send(200, json.dumps({"df": json.dumps([{"noctis_pg": sql}]), "id": qid, "type": "df"}))
        self._send(404, '{"error":"not found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/v0/update_sql" or MODE == "patched":
            return self._send(200, '{"error":"The rest of the API is not ported yet.","type":"error"}')
        try:
            data = json.loads(raw)
            Handler.cache[data["id"]] = data["sql"]
        except Exception:
            return self._send(400, '{"type":"error"}')
        self._send(200, json.dumps({"id": data["id"], "text": data["sql"], "type": "sql"}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
