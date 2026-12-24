#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: affected release, probed routes open
# closed: affected release, probed routes behind the login page
# patched: fixed release
# other: unrelated site that answers 200 everywhere
MODE = os.environ.get("VASION_PRINT_MODE", "patched")
APP, HOST = ("20.0.2786", "22.0.1049") if MODE == "patched" else ("20.0.2140", "22.0.893")

ABOUT = ('About PrinterLogic Virtual Appliance\n<div id="va-react-content"\n'
         ' versions=\'{"appliance":{"previous":"unavailable","current":"%s","latest":"unavailable",'
         '"date":"01\\/01\\/1970"},"host":{"current":"%s","latest":"unavailable"},'
         '"updating":{"toVersion":""}}\'></div>') % (APP, HOST)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><title>Intranet</title>Welcome</html>")
        elif self.path == "/admin/design/management_accountts_pcabout.php":
            # the real page answers 500 and still carries the data
            self._send(500, ABOUT)
        elif self.path == "/console_release/common/validate_user.php?license_check=1&printerId=4":
            # still served by the fixed release here: the release must gate the finding
            if MODE == "closed":
                self._send(302, "", location="/admin/index.php")
            else:
                self._send(200, '[{"pull_printer":null,"global_pull_printer":0,"app_installed":null,'
                                '"secure_release":null,"ldap_rfid":"0","global_secure_release":0,'
                                '"full_binding":0,"binding":1}]', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
