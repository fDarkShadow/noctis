#!/usr/bin/env python3
"""Mock for Amcrest IP cameras — unauthenticated /current_config/Sha1Account1
credential disclosure (CVE-2017-8229 and the rest of the Jun 2019 advisory).
Ported from OpenVAS NASL 2019/amcrest/gb_amcrest_ip_camera_mult_vuln_jun19.nasl
(GPL-2.0-only).

vuln    : /current_config/Sha1Account1 serves the account database (clear-text
          passwords, default admin/admin) without authentication.
patched : the file needs authentication (401). Every other path answers with
          the camera's login page (HTTP 200, including the NASL's
          'version=@WebVersion@' marker), so a feed that keys on a 200 reply
          or on the homepage fingerprint alone would raise a false positive.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("AMCREST_MODE", "patched") == "vuln"

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>WEB SERVICE</title>
<script src="/jsBase/lib/jquery.js?version=@WebVersion@"></script>
</head><body><div id="login">
<input type="text" id="login_user"><input type="password" id="login_psw">
</div></body></html>
"""

# Shape of the real firmware dump (keys alphabetical, " : " separators).
ACCOUNT_DB = """{
   "DevInformation" : {
      "SerialID" : "AMC0NOCTIS00000A",
      "DeviceType" : "IPM-721S"
   },
   "Groups" : [
      {
         "AuthorityList" : [ "Monitor_01", "Replay_01", "AuthUserMag" ],
         "Id" : 1,
         "Memo" : "administrator group",
         "Name" : "admin"
      },
      {
         "AuthorityList" : [ "Monitor_01", "Replay_01" ],
         "Id" : 2,
         "Memo" : "user group",
         "Name" : "user"
      }
   ],
   "Users" : [
      {
         "AuthorityList" : [ "Monitor_01", "Replay_01", "AuthUserMag" ],
         "Group" : "admin",
         "Id" : 1,
         "Memo" : "admin 's account",
         "Name" : "admin",
         "Password" : "admin",
         "Reserved" : true,
         "Sharable" : true
      },
      {
         "AuthorityList" : [ "Monitor_01", "Replay_01" ],
         "Group" : "user",
         "Id" : 2,
         "Memo" : "user 's account",
         "Name" : "viewer",
         "Password" : "NoctisMockPw1",
         "Reserved" : false,
         "Sharable" : true
      }
   ]
}
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/current_config/"):
            if VULN_MODE and path == "/current_config/Sha1Account1":
                self._send(200, ACCOUNT_DB, "application/octet-stream")
            else:
                self._send(401, "<html><body>401 Unauthorized</body></html>",
                           "text/html",
                           {"WWW-Authenticate": 'Digest realm="Login to AMC0NOCTIS00000A", qop="auth", nonce="1", opaque="0"'})
        else:
            self._send(200, LOGIN_PAGE, "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
