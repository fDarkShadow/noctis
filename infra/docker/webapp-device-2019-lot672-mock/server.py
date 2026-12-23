#!/usr/bin/env python3
"""AShop, Jobgator, HiIpcam and Intelbras TIP 200 behaviour.

L672_PRODUCT: ashop | jobgator | hiipcam | tip200
L672_MODE:    vuln | patched
L672_VARIANT: "" | other (same paths, not the product) | slow (every reply is slow, no injection)
              | catchall (the leaked content on every request) | noauth (tip200: no login asked)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("L672_PRODUCT", "ashop")
VULN = os.environ.get("L672_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L672_VARIANT", "")
ADSL = ('var adslenable = "1" ;\nvar username = "example" ;\nvar password = "example" ;\n'
        'var dns1 = "192.0.2.1" ;\n')
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "SIPPhone" if PRODUCT == "tip200" and VARIANT != "other" else "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, value, quote):
        """Sleep like the database would when the value breaks out of its string."""
        m = re.search(r"SLEEP\((\d+)\)", value)
        if VULN and m and quote in value:
            time.sleep(min(int(m.group(1)), 5))
        if VARIANT == "slow":
            time.sleep(2)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if PRODUCT == "ashop" and url.path == "/index.php":
            if VARIANT == "other":
                return self._send(200, "<html>Another shop</html>")
            self._sleep(args.get("shop", [""])[0], "')")
            return self._send(200, '<html><link href="includes/ashopcss.inc.php" rel="stylesheet"></html>')
        if PRODUCT == "jobgator" and url.path == "/agents/Find-Jobs":
            field = "keyword" if VARIANT == "other" else "experience"
            return self._send(200, '<form method="post"><select name="%s"></select>'
                                   '<input type="submit" name="btnsearch"></form>' % field)
        if PRODUCT == "hiipcam":
            if VARIANT == "catchall":
                return self._send(200, ADSL)
            if url.path == "/cgi-bin/getadslattr.cgi":
                if VARIANT == "other" or not VULN:
                    return self._send(200, "<html>login</html>")
                return self._send(200, ADSL)
        if PRODUCT == "tip200" and url.path == "/cgi-bin/cgiServer.exx":
            if VARIANT != "noauth" and self.headers.get("Authorization") != "Basic dXNlcjp1c2Vy":
                return self._send(401, "Unauthorized")
            command = unquote(url.query)
            if VARIANT == "catchall" or (VULN and command == 'command=dumpConfigFile("/etc/passwd")'):
                return self._send(200, "/etc/passwd" + PASSWD)
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if PRODUCT == "jobgator" and urlsplit(self.path).path == "/agents/Find-Jobs":
            self._sleep(parse_qs(body).get("experience", [""])[0], '"')
            return self._send(200, "<html>0 jobs</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
