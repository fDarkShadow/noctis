#!/usr/bin/env python3
"""GFI Archiver ArchiverSpaApi (CVE-2025-35940) and Telerik upload handler (CVE-2024-11948). Modes (GFI_MODE): vuln (tokens signed with the shared key
are accepted), patched (another key), open (answers everything, no authentication at all),
echo (reflects uploads back)."""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GFI_MODE", "patched")
SHARED = ('#L_yJh-hWb!D_HkUxv3Hg8?52Bf9+ZuWFM@2xK7bGpT*yzG*jv3RDYW-SHsRMPcu@^3BNN!!VFfwz-c$Za+cS86UAm3FjAjgekF%GEyVRtS-nh^RgqnaLZWtEcVQGPv+')
KEY = SHARED if MODE == "vuln" else "a-key-generated-per-installation"


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid(token):
    try:
        head, claims, sig = token.split(".")
        want = hmac.new(KEY.encode(), (head + "." + claims).encode(), hashlib.sha256).digest()
        data = json.loads(unb64(claims))
        return (hmac.compare_digest(want, unb64(sig)) and data["iss"] == "GFI Archiver"
                and data["nbf"] <= time.time() <= data["exp"])
    except (ValueError, KeyError):
        return False

# CVE-2024-11948: Telerik RadAsyncUpload handler. Only the vuln mode accepts the settings made with the default key.
RAU_PATH = "/Archiver/Telerik.Web.UI.WebResource.axd?type=rau"
RAU_DEFAULT = ("ATTu5i4R+ViNFYO6kst0jC11wM/1iqH+W/isjhaDjNuCI7eJ/BY5d1E9eqZK27CJCMuon9u8/hgRIM/cTlgLlv4qOYjPBjs81Y3dAZAdtIr3TXiCmZi9M09a1BYMxjvGKfVky3b7PoOppeWS/3rglRz+k6vJPHJ6XN7FeOPwogtkUK+rVtxVkbM1c2vaKmO/QzAaeEK3rnIXuHN31yujs9lq8/n2u76zLgthZ1l4VHq+WeJt0KI4czTfrT6QhMSmqT/ypO6aa4xwxd/4gpildc4ilvMicisz3EsX+iOkAXmCPlRmkDeMT/JMkvpJyJxv6kuVl2fLxluBIwTP5suY4AUf+busEZPZsr0l26S/3UCytMyzCQSQIa6AjqKXsiFrhg/asoQbc2gpptlUrR2hVs5gVL3UH6DmqkNwKMxu1ivKc/CXjs+JDycX6RQwmVexKztoNYqKbUX+MDfDx0gzL1eyXdizqJnpNvrWVe5ppk1SFl/74Bj1utUp4Bc8Hds2RnB+LT9fQBNiWnwCypL8b9qM4+Icj3bnQxomqZsfCX5qKiPu3pst75YSbiz9EnAjm32bkizTp/gVucx700Hzpa/E0qndozOhYAwK9d344oQUZzpGskFh1slJvOlbmTniJ6W9DWACtHvmJPDoSmVEhga0+M4DCAmax13vheBvXK7lGYmqYgV06RIBBPjtFDZzzcaXxwoPG/88s7HOBdLcAjMIholIaOevqlukzEx5E3aX97iHynuvJLUwjTvlXVndMVAMKG5fW6MKhzRd+rrakCwYqQV43UN4L7/MlwWsnpSM8BbSBW23NWvnrW7yGkJ1Bg42gQBk0eYi7a2xgpjEo/E7gpvQS0NTHqxVoHVL+CNRzXtcnoFjAmXfPjt3L7Wk07JHMpLgLYnqA2qXEfDu3HBMGpjeMSJI0rygJg4qC9Ca+5iBg1FIYdn0XaXb+SpOqJO21uxugrNRXno4Hei36M/7eER7WpqeW2x2zybrNm9euhMi/fxz6IPK+9JaIs9H&6R/cGaqQeHVAzdJ9wTFOyCsrMSTtqcjLe8AHwiPckPDUwecnJyNlkDYwDQpxGYQ9hs6YxhupK310sbCbtXB4H6Dz5rGNL40nkkyo4j2clmRr08jtFsPQ0RpE5BGsulPT3l0MxyAvPFMs8bMybUyAP+9RB9LoHE3Xo8BqDadX3HTm9fLowZsSG1mduE0zfyrJxg6L1QuIVne83dmr2l3ZYg3uvRgTqe3glVYOrb+4LmDXjJU5NOWh8NdxtLqHhtAumCs2gg7LLX+N7ECKHc+n5jizD5ECNpqc2KEROmt743mT4JRBB9x1f0gX5IrKBJECdZ86JyDb4PEIuHpQwM+1SA==")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        name = re.search(r'name="fileName"\r\n\r\n([A-Za-z0-9.-]+)\r\n', body)
        if self.path == RAU_PATH and name and MODE == "echo":
            self._send(200, body, "text/plain")
        elif self.path == RAU_PATH and name and MODE == "vuln" and RAU_DEFAULT in body:
            self._send(200, json.dumps({"fileInfo": {"FileName": name.group(1), "ContentLength": 12}, "metaData": "x"}))
        elif self.path == RAU_PATH:
            self._send(500, "error", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        if self.path == RAU_PATH and MODE in ("vuln", "patched", "echo"):
            self._send(200, '{ "message" : "RadAsyncUpload handler is registered successfully, however, it may not be accessed directly." }')
            return
        if self.path != "/ArchiverSpaApi/api/archive/search/saved":
            self._send(404, "Not found", "text/plain")
            return
        auth = self.headers.get("Authorization", "")
        if MODE == "open" or (auth.startswith("Bearer ") and valid(auth[7:])):
            self._send(200, '{"Code":200,"Version":"20240.1126.157.0","Payload":[]}')
        else:
            self._send(401, '{"Message":"Authorization has been denied for this request."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
