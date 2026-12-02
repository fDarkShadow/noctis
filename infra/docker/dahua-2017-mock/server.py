#!/usr/bin/env python3
"""Mock for Dahua CVE-2017-7925 / CVE-2017-7927 — unauthenticated account-database download
(/current_config/Account1, /current_config/passwd) + pass-the-hash login on /RPC2_Login.
Ported from OpenVAS NASL 2017/gb_dahua_auth_bypass_03_17.nasl (GPL-2.0-only).

DAHUA2017_MODE:
  vuln       GEN3 firmware: Account1 exposed, challenge login accepts MD5(user:random:hash)
  vuln_gen2  GEN2 firmware: passwd exposed, OldDigest login accepts the stored hash
  disclose   GEN2 passwd exposed, but the hash login is rejected (disclosure-only branch)
  patched    config files need auth (401), hash logins rejected
"""
import hashlib
import json
import os
import random
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DAHUA2017_MODE", "patched")

REALM = "Login to 4L0B3F7PAZ12345"
ADMIN_PW = "N0ct1sMockPw!"
# Web3.0 stored hash = upper(md5(user:realm:password)) — what Account1 exposes.
GEN3_HASH = hashlib.md5(f"admin:{REALM}:{ADMIN_PW}".encode()).hexdigest().upper()
GEN2_HASH = "6QNMIQGe"  # 8-char legacy Dahua hash, as in /current_config/passwd

ACCOUNT1 = """{
   "DevInformation" : {
      "DeviceType" : "IPC-HDW4431C-A",
      "SerialNumber" : "4L0B3F7PAZ12345"
   },
   "Groups" : [
      { "AuthorityList" : [ "Monitor_01" ], "Id" : 1, "Memo" : "administrator group", "Name" : "admin" }
   ],
   "Users" : [
      {
         "AuthorityList" : [ "AuthUserMag", "Monitor_01" ],
         "Group" : "admin",
         "Id" : 1,
         "Memo" : "admin 's account",
         "Name" : "admin",
         "Password" : "%s",
         "Reserved" : true,
         "Sharable" : true
      },
      {
         "AuthorityList" : [ "Monitor_01" ],
         "Group" : "user",
         "Id" : 2,
         "Memo" : "viewer",
         "Name" : "viewer",
         "Password" : "0B2C1A8E9F3D4E5F60718293A4B5C6D7",
         "Reserved" : false,
         "Sharable" : true
      }
   ]
}
""" % GEN3_HASH

PASSWD = (
    "id:name:passwd:groupid:sharable:memo:authList\n"
    "1:admin:%s:1:1:admin 's account:AuthUserMag,Monitor_01\n"
    "2:viewer:tlJwpbo6:2:1:viewer:Monitor_01\n" % GEN2_HASH
)

SESSIONS = {}  # session -> random challenge
LOCK = threading.Lock()


def _json(obj):
    return json.dumps(obj)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def do_GET(self):
        if self.path == "/current_config/Account1" and MODE == "vuln":
            self._send(200, ACCOUNT1, "application/octet-stream")
        elif self.path == "/current_config/passwd" and MODE in ("vuln_gen2", "disclose"):
            self._send(200, PASSWD, "application/octet-stream")
        elif self.path.startswith("/current_config/"):
            self._send(401, "Unauthorized")
        else:
            self._send(200, "<html><title>WEB SERVICE</title></html>", "text/html")

    def do_POST(self):
        if self.path != "/RPC2_Login":
            self._send(404, "Not found")
            return
        try:
            req = json.loads(self._body() or "{}")
        except ValueError:
            self._send(200, _json({"result": False, "error": {"code": 287637505, "message": "Invalid request"}}), "application/json")
            return
        rid = req.get("id", 0)
        method = req.get("method")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if method == "global.logout":
            with LOCK:
                SESSIONS.pop(req.get("session"), None)
            self._send(200, _json({"id": rid, "params": None, "result": True, "session": req.get("session")}), "application/json")
            return
        if method != "global.login":
            self._send(200, _json({"id": rid, "result": False, "error": {"code": 268894210, "message": "Method not found"}}), "application/json")
            return

        sess = req.get("session")
        if not sess:
            # Step 1: challenge.
            sess = random.randint(100000000, 2000000000)
            chal = str(random.randint(10**8, 10**9))
            with LOCK:
                SESSIONS[sess] = chal
            self._send(200, _json({
                "error": {"code": 268632079, "message": "Component error: login challenge!"},
                "id": rid,
                "params": {"authorization": "c0ffee", "encryption": "Default", "random": chal, "realm": REALM},
                "result": False,
                "session": sess,
            }), "application/json")
            return

        # Step 2: answer.
        with LOCK:
            chal = SESSIONS.get(sess)
        user = params.get("userName", "")
        pw = params.get("password", "")
        auth = params.get("authorityType", "")
        ok = False
        if chal is not None and user == "admin" and str(self.headers.get("Dhwebclientsessionid", "")) == str(sess):
            if MODE == "vuln" and auth == "Default":
                ok = pw == hashlib.md5(f"admin:{chal}:{GEN3_HASH}".encode()).hexdigest().upper()
            elif MODE == "vuln_gen2" and auth == "OldDigest":
                ok = pw == GEN2_HASH
        if ok:
            self._send(200, _json({"id": rid, "params": None, "result": True, "session": sess}), "application/json")
        else:
            self._send(200, _json({"error": {"code": 268632085, "message": "Component error: User or password not valid!"},
                                   "id": rid, "params": None, "result": False, "session": sess}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
