#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NETGEAR_R6850_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    # vuln: firmware 1.1.0.88 serves both pages. patched: newer firmware and BRS_top.html behind a login.
    # other: another NETGEAR model on the same firmware number.
    def do_GET(self):
        fw = "V1.1.0.90_1.0.1" if MODE == "patched" else "V1.1.0.88_1.0.1"
        model = "R6220" if MODE == "other" else "R6850"
        # catchall: the debug fields come back for any page name (CVE-2024-30570 control).
        debug = "<html><body><table><tr><td>Product model name</td><td>%s</td></tr><tr><td>WAN connection type</td><td>Static IP</td></tr></table></body></html>" % model
        if self.path == "/currentsetting.htm":
            self._send(200, "Firmware=%sPR\r\nRegionTag=%s_PR\r\nRegion=PR\r\nModel=%s\r\nInternetConnectionStatus=DOWN\r\nSOAPVersion=3.21\r\n" % (fw, model, model), "text/plain")
        elif self.path == "/BRS_top.html" and MODE != "patched":
            self._send(200, '<html><head><title>NETGEAR Router</title></head><body><img src="image/netgear.gif" alt="NETGEAR"><div class="model">%s</div><div class="fw">Router Firmware Version<br>%s</div></body></html>' % (model, fw))
        elif (self.path == "/debuginfo.htm" and MODE != "patched") or MODE == "catchall":
            self._send(200, debug)
        else:
            self._send(401, "401 Authorization Required", extra={"WWW-Authenticate": 'Basic realm="NETGEAR %s"' % model})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
