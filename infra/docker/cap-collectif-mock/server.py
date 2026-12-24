#!/usr/bin/env python3
"""Cap Collectif /graphql/internal. vuln: cursor objects are instantiated; patched: ignored; broken: every cursor fails."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
import base64
import json

MODE = os.environ.get("CAPCO_MODE", "patched")
DEBATE_ID = "RGViYXRlOm5vY3RpcytkZWJhdGU/"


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

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/graphql/internal":
            return self._send(404, "{}")
        req = json.loads(raw)
        if "projects(" in req["query"]:
            if MODE == "nodebate":
                return self._send(200, '{"data":{"projects":{"edges":[]}}}')
            # PHP escapes "/" in JSON.
            return self._send(200, json.dumps({"data": {"projects": {"edges": [{"node": {"steps": [
                {"__typename": "DebateStep", "debate": {"id": DEBATE_ID}}]}}]}}}, separators=(",", ":")).replace("/", "\\/"))
        variables = req.get("variables", {})
        cursor = base64.b64decode(variables.get("c") or "").decode()
        fails = MODE == "broken" or (MODE == "vuln" and 'O:7:"Closure"' in cursor)
        if variables.get("id") != DEBATE_ID or fails:
            return self._send(200, '{"errors":[{"message":"Internal server Error"}],"data":{"node":{"alternateArguments":null}}}')
        return self._send(200, '{"data":{"node":{"alternateArguments":{"pageInfo":{"hasNextPage":false}}}}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
