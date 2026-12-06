#!/usr/bin/env python3
"""NETGEAR WNDAP350 / WN604 access point web UI mock — CVE-2024-6646.

Modes (NETGEAR_WNDAP_MODE):
  vuln         WN604 firmware <= 20240710: /downloadFile.php?file=config returns the
               configuration file without login (the bare path needs a session).
  vuln_legacy  WNDAP350 firmware 2.0.1 / 2.0.9: the bare /downloadFile.php returns it
               (no `file` parameter needed); ?file=config is refused.
  patched      both paths redirect to the login page (session required).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NETGEAR_WNDAP_MODE", "patched")

LOGIN_PAGE = """<html>
<head><title>Netgear</title></head>
<body>
<form name="loginform" action="login.php" method="post">
User Name <input type="text" name="username"> Password <input type="password" name="password">
<input type="submit" value="Login">
</form>
<span>&copy; NETGEAR, Inc. All rights reserved.</span>
</body>
</html>
"""

# `key value` lines, as the device's configuration export.
CONFIG = """system:basicSettings:apName netgear-ap
system:basicSettings:adminName admin
system:basicSettings:adminPasswd Mock-Secret-Pa55
system:basicSettings:countryRegion 840
system:staSettings:staSettingTable:wlan0:sta:wlanType 0
system:staSettings:staSettingTable:wlan0:sta:wepPassPhrase
system:staSettings:staSettingTable:wlan0:sta:presharedKey MockWifiKey123
system:wdsSettings:wdsSettingTable:wlan0:wds:wdsPresharedkey MockWdsKey456
system:ntpSettings:ntpServer pool.ntp.org
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _config(self):
        self._send(200, CONFIG, "application/force-download",
                   {"Content-Disposition": 'attachment; filename="config"'})

    def _to_login(self):
        self._send(302, LOGIN_PAGE, extra={"Location": "/index.php"})

    def do_GET(self):
        path = self.path
        if path in ("/", "/index.php", "/index.php?page=master", "/login_button.html"):
            self._send(200, LOGIN_PAGE)
        elif path == "/downloadFile.php?file=config":
            if MODE == "vuln":
                self._config()
            else:
                self._to_login()
        elif path == "/downloadFile.php":
            if MODE == "vuln_legacy":
                self._config()
            else:
                self._to_login()
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
