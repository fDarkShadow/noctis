#!/usr/bin/env python3
"""FreeSWITCH mod_xml_rpc mock for CVE-2018-19911 (api/system command execution).

Reproduces the HTTP side of mod_xml_rpc (xmlrpc-c Abyss server, port 8080 on a
real install) as checked against a real FreeSWITCH 1.11.3 with the module loaded:

- Abyss percent-decodes the whole request URI before splitting off the query,
  and mod_xml_rpc passes the decoded query as the argument of the API command
  named after /api/, /txtapi/, /webapi/ or /xmlapi/.
- `system <cmd>` runs <cmd> through popen("/bin/sh") and streams its output
  raw. Under /txtapi/ the header block is closed first (Content-Type:
  text/plain + blank line), so the output is the body; under /api/ the module
  leaves the header block open and the raw output lands right after the last
  header line, with no blank line before it.
- When auth-realm/auth-user/auth-pass are set (the shipped xml_rpc.conf.xml
  sets freeswitch / works), a request without matching Basic credentials gets
  the Abyss 401 page with `WWW-Authenticate: Basic realm="freeswitch"`.
- With `disable_system_api_commands=true` in vars.xml (hardened installs; not
  the upstream vanilla default) `system` is not registered and the module
  answers "INVALID COMMAND!".

The mock only "executes" the benign proof the feed sends, `echo NOCTIS$((a+b))`,
by computing the sum; any other command prints nothing.

FREESWITCH_MODE:
  vuln            no auth configured, system API enabled        -> QoD 97
  vuln_defaultpw  auth enabled with the shipped freeswitch/works -> QoD 97
  patched         auth enabled with a changed password           -> clean
  patched_nosys   no auth, but system API disabled (hardened)       -> clean
"""
import base64
import os
import re
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("FREESWITCH_MODE", "patched")
AUTH_PASS = {"vuln_defaultpw": "works", "patched": "N0ct1s-Str0ng-Secret"}.get(MODE)
SYSTEM_API = MODE in ("vuln", "vuln_defaultpw")
SERVER = "FreeSWITCH-1.6.20-release~64bit-mod_xml_rpc"
ABYSS = "Freeswitch xmlrpc-c_abyss /1.26.0"
PROOF = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")
ERR401 = (
    "<HTML><HEAD><TITLE>Error 401</TITLE></HEAD><BODY><H1>Error 401</H1>"
    "<P>Unauthorized</P><p><HR><b><i><a href=\"http://xmlrpc-c.sourceforge.net\">"
    "ABYSS Web Server for XML-RPC For C/C++</a></i></b> version 1.26.0<br></p></BODY></HTML>"
)
ERR404 = ERR401.replace("401", "404").replace("Unauthorized", "No such file or directory.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _raw(self, data):
        self.wfile.write(data.encode())
        self.close_connection = True

    def _error(self, code, extra=""):
        body = ERR401 if code == 401 else ERR404
        reason = "Unauthorized" if code == 401 else "Not Found"
        self._raw(
            f"HTTP/1.1 {code} {reason}\r\n{extra}Content-type: text/html\r\n"
            f"Content-length: {len(body)}\r\nConnection: close\r\n"
            f"Date: {formatdate(usegmt=True)}\r\nServer: {ABYSS}\r\n\r\n{body}"
        )

    def _authorized(self):
        if AUTH_PASS is None:
            return True
        hdr = self.headers.get("Authorization", "")
        if not hdr.lower().startswith("basic "):
            return False
        try:
            user, _, pw = base64.b64decode(hdr[6:].strip()).decode().partition(":")
        except Exception:
            return False
        return user.split("@")[0] == "freeswitch" and pw == AUTH_PASS

    def do_GET(self):
        # Abyss: decode the whole URI, then split at the first '?'
        uri = unquote(self.path)
        path, _, query = uri.partition("?")
        m = re.search(r"/(api|txtapi|webapi|xmlapi)/([^/]*)", path)
        if not m:
            self._error(404)
            return
        if not self._authorized():
            self._error(401, 'WWW-Authenticate: Basic realm="freeswitch"\r\n')
            return
        kind, command = m.group(1), m.group(2)
        head = (
            f"HTTP/1.1 200 OK\r\nConnection: close\r\n"
            f"Date: {formatdate(usegmt=True)}\r\nServer: {SERVER}\r\n"
        )
        ctype = {"txtapi": "text/plain", "webapi": "text/html", "xmlapi": "text/xml"}.get(kind)
        if ctype:
            head += f"Content-Type: {ctype}\r\n\r\n"
        if command == "system" and SYSTEM_API:
            p = PROOF.match(query)
            out = f"NOCTIS{int(p.group(1)) + int(p.group(2))}\n" if p else ""
            self._raw(head + out)
        elif command == "status":
            body = "UP 0 years, 0 days, 1 hour, 2 minutes\nFreeSWITCH (Version 1.6.20) is ready\n"
            self._raw(head + ("" if ctype else "Content-Type: text/plain\r\n\r\n") + body)
        else:
            self._raw(head + ("" if ctype else "Content-Type: text/plain\r\n\r\n") + "INVALID COMMAND!\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
