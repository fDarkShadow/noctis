#!/usr/bin/env python3
"""FreePBX 13 hotelwakeup module (admin/ajax.php?module=hotelwakeup&command=savecall) mock.

FPBX_MODE:
  vuln     the module's ajaxRequest() sets authenticate=false: an unauthenticated POST with a
           matching Referer reaches the handler (a past date is refused, no call file written)
  patched  the module requires a login: 401 "Not Authenticated"
  echo     honeypot that answers every request 200 with the request body
FPBX_DIR   install folder (default "" = web root)
Without a Referer for this host the framework answers 403 "ajaxRequest declined - Referrer".
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FPBX_MODE", "patched")
DIR = os.environ.get("FPBX_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj, raw=None):
        body = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"error": "Not Found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, None, raw)
        if u.path != DIR + "/admin/ajax.php":
            return self._send(404, {"error": "Not Found"})
        q = parse_qs(raw.decode(errors="replace"))
        if q.get("module", [""])[0] != "hotelwakeup" or q.get("command", [""])[0] != "savecall":
            return self._send(501, {"error": "ajaxRequest not found"})
        ref = self.headers.get("Referer")
        if not ref or urlsplit(ref).netloc != self.headers.get("Host"):
            return self._send(403, {"error": "ajaxRequest declined - Referrer"})
        if MODE != "vuln":
            return self._send(401, {"error": "Not Authenticated"})
        day, tm = q.get("day", [""])[0], q.get("time", [""])[0]
        if not day or not tm:
            return self._send(200, {"status": False, "message": "Cannot schedule the call, due to insufficient data"})
        try:
            t = time.mktime(time.strptime(day + " " + tm, "%Y-%m-%d %H:%M"))
        except ValueError:
            t = 0
        if t <= time.time():
            fmt = "%a, %d %b %Y %H:%M:%S +0000"
            return self._send(200, {"status": False, "message":
                "Cannot schedule the call the scheduled time is in the past. [Time now: %s] [Wakeup Time: %s]"
                % (time.strftime(fmt), time.strftime(fmt, time.localtime(t)))})
        return self._send(200, {"status": True})

    do_PUT = do_POST


if __name__ == "__main__":
    serve(Handler, HTTPServer)
