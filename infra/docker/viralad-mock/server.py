#!/usr/bin/env python3
"""Mock of the ArielBrailovsky-ViralAd plugin file inc/anuncio.php (CVE-2025-2106, CVE-2025-2107).

VIRALAD_MODE
  vuln     Runs the injected read (UNION SELECT a*b, or an extractvalue() error).
  patched  Casts id to an integer: no injection.
  echo     Echoes the request's id back in the reply, never evaluating it.
  other    No plugin.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VIRALAD_MODE", "patched")
PATH = "/wp-content/plugins/arielbrailovsky-viralad/inc/anuncio.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self, error, data, ajustes=None):
        out = {"error": error, "success": not error, "data": data}
        if not error:
            out["ajustes"] = ajustes
        out["output"] = ""
        self._send(200, json.dumps(out, separators=(",", ":")))

    def _run(self, params):
        url = urlsplit(self.path)
        if url.path != PATH or MODE == "other":
            self._send(404, "Not found")
            return
        if not re.fullmatch("[1-8b-y]{20}", params.get("security", "")):
            self._reply(True, "security break")
            return
        ident = params.get("id", "")
        if MODE == "echo":
            self._reply(True, "bad id " + ident)
            return
        if self.command == "GET":
            m = re.fullmatch(r"0 UNION SELECT (\d+)\*(\d+),2,3,4,5,6,7,8", ident)
            if MODE == "vuln" and m:
                first = str(int(m[1]) * int(m[2]))
                self._reply(False, {"0": first, "id": first, "1": "2", "text": "2"}, [])
            elif not ident:
                self._reply(True, "get: parameter fail")
            else:
                self._reply(False, {"text": None}, [])
            return
        m = re.fullmatch(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", ident)
        if params.get("accion") != "reset":
            self._reply(True, "error desconocido")
        elif MODE == "vuln" and m:
            self._reply(True, "reset: XPATH syntax error: '~%d'" % (int(m[1]) * int(m[2])))
        else:
            self._reply(False, "0")

    def do_GET(self):
        self._run({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._run({k: v[0] for k, v in parse_qs(body).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
