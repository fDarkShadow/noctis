#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# vuln: realtime graph extension < 777, the retry option injected through snmp_oid changes the reply time.
# patched: 777, the value is refused and the reply is immediate. slow: every SNMP graph takes as long.
MODE = os.environ.get("PFMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/pandora_console/extensions/realtime_graphs/ajax.php":
            self._send(404, "Not found")
            return
        if form.get("graph") == "snmp_module":
            m = re.fullmatch(r"-r(\d)", form.get("snmp_oid", ""))
            if MODE == "vuln" and m:
                time.sleep(int(m[1]) + 1)
            elif MODE == "slow":
                time.sleep(5)
        self._send(200, '{\n\t"label": "",    \n\t"data": [["%d", 0]]\n}' % time.time())


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
