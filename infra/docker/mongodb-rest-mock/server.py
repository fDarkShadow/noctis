#!/usr/bin/env python3
"""MongoDB 2.x HTTP interface mock — /<db>/$cmd/?filter_eval=<javascript>.

The mock does not run JavaScript: it evaluates the one function shape the feed sends,
  function() { val=db.version(); return 'WORD'+(A*B)+'_'+val; }
and answers in the format of the 2.4 REST interface ({ "offset" : 0, "rows": [ { "retval" : ... } ],
"total_rows" : 1 ... }).

MONGO_MODE:
  vuln     REST enabled, filter_eval executed (version 2.4.9)
  patched  REST enabled, scripting refused ("no scripting")
  echo     honeypot: returns the request's filter_eval text inside a retval field, executes nothing
  norest   web admin page only: "REST is not enabled"
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("MONGO_MODE", "patched")
VERSION = "2.4.9"
FN = re.compile(r"^function\(\)\s*\{\s*val=db\.version\(\);\s*return '([A-Za-z]+)'\+\((\d+)\*(\d+)\)\+'_'\+val;\s*\}$")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if not u.path.startswith("/admin/$cmd"):
            return self._send(200, "<html><body>mongod web admin</body></html>", "text/html")
        if MODE == "norest":
            return self._send(200, "REST is not enabled.  use --rest to turn on")
        fn = q.get("filter_eval", "")
        if MODE == "echo":
            body = '{\n "offset" : 0,\n "rows": [\n { "retval" : %s }\n ],\n "total_rows" : 1\n}' % json.dumps(fn)
            return self._send(200, body, "application/json")
        if MODE == "patched":
            return self._send(200, '{ "ok" : 0, "errmsg" : "no scripting" }', "application/json")
        m = FN.match(fn)
        if not m:
            return self._send(200, '{ "ok" : 0, "errmsg" : "bad filter" }', "application/json")
        val = "%s%d_%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), VERSION)
        body = ('{\n "offset" : 0,\n "rows": [\n { "retval" : "%s" }\n ],\n "total_rows" : 1 ,\n'
                ' "millis" : 0\n}' % val)
        self._send(200, body, "application/json")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
