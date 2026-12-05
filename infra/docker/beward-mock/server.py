#!/usr/bin/env python3
"""Mock for the Beward N100 IP camera servetest command injection (CVE-2025-34042,
ZSL-2019-5512).

Embedded Boa web server (Server: Boa/0.94.14rc21). /cgi-bin/operator/servetest
needs HTTP Basic auth; with cmd=ntp the CGI runs
"ntpdate -s <ServerName> >/dev/null 2>&1" through system() and its stdout reaches
the socket before the CGI's own headers (the advisory's sample shows the `id`
line between "Connection: close" and "Content-type: text/plain").

The shell is emulated, no real command runs: the ServerName value is URL-decoded,
`${IFS}` is read as a space, the line is cut at `||`, and the last stage of the
`|` pipeline prints its output. Known stages: `echo` whose argument may hold
`expr A - B` in backticks and/or `$((A-B))` (integer differences), and `id`.
A non-empty server name before the first `|` makes the emulated ntpdate wait for an
NTP reply that never comes (NTP_WAIT seconds, default 5) before the CGI answers,
as Boa only sends the CGI output once the CGI's headers are complete; an empty
server name makes it exit at once.

vuln:          firmware M2.1.6.04C014 — the injection runs.
vuln_noexpr:   same, BusyBox without the expr applet (only $((...)) computes).
vuln_short:    same, but ServerName is cut to 16 characters before system(), so only
               a short command such as `|id||` survives.
patched:       ServerName must be a host name ([A-Za-z0-9.-]); anything else is
               refused with the raw value reflected in the body (reflection TN).
BEWARD_CREDS   "user:password" accepted by Basic auth (default admin:admin).
Every other path answers 404, like Boa.
"""
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("BEWARD_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexpr", "vuln_short")
HAS_EXPR = MODE != "vuln_noexpr"
CREDS = os.environ.get("BEWARD_CREDS", "admin:admin")
NTP_WAIT = float(os.environ.get("NTP_WAIT", "5"))
AUTH = "Basic " + base64.b64encode(CREDS.encode()).decode()

EXPR_RE = re.compile(r"`expr\s+(\d+)\s*-\s*(\d+)`")
ARITH_RE = re.compile(r"\$\(\((\d+)\s*-\s*(\d+)\)\)")
ID_OUT = "uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm)\n"


def run_shell(server_name):
    """stdout of: ntpdate -s <server_name> >/dev/null 2>&1"""
    line = server_name.replace("${IFS}", " ").split("||")[0]
    stages = line.split("|")
    if len(stages) < 2:
        return ""  # plain ntpdate, silenced
    last = stages[-1].strip()
    if not last:
        return ""
    word = last.split()[0]
    if word == "echo":
        arg = last[5:]
        arg = EXPR_RE.sub(lambda m: str(int(m.group(1)) - int(m.group(2))) if HAS_EXPR else "", arg)
        arg = ARITH_RE.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
        return arg + "\n"
    if word == "id":
        return ID_OUT
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _raw(self, code, reason, extra_head, body, ct="text/plain"):
        head = "HTTP/1.1 %d %s\r\nDate: Sun, 01 Jan 2012 10:15:53 GMT\r\n" \
               "Server: Boa/0.94.14rc21\r\nAccept-Ranges: bytes\r\nConnection: close\r\n" % (code, reason)
        data = (head + extra_head + "Content-type: %s\r\n\r\n" % ct + body).encode()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != "/cgi-bin/operator/servetest":
            self._raw(404, "Not Found", "", "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>"
                      "<BODY><H1>404 Not Found</H1>The requested URL was not found on this server.</BODY></HTML>",
                      "text/html")
            return
        if self.headers.get("Authorization", "") != AUTH:
            self._raw(401, "Unauthorized", 'WWW-Authenticate: Basic realm="N100 H.264 IP Camera"\r\n',
                      "<HTML><HEAD><TITLE>401 Unauthorized</TITLE></HEAD>"
                      "<BODY><H1>401 Unauthorized</H1>Your client does not have permission to get URL "
                      "%s from this server.</BODY></HTML>" % path, "text/html")
            return
        params = {}
        for pair in query.split("&"):
            k, _, v = pair.partition("=")
            params[k] = unquote(v)
        if params.get("cmd") != "ntp":
            self._raw(200, "OK", "", "unknown cmd\n1 FAIL\n")
            return
        name = params.get("ServerName", "")
        if VULN:
            if MODE == "vuln_short":
                name = name[:16]
            # The command's stdout reaches the socket ahead of the CGI headers.
            if name.replace("${IFS}", " ").split("|")[0].strip():
                time.sleep(NTP_WAIT)  # ntpdate waiting on the server
            out = run_shell(name)
            self._raw(200, "OK", out, "ntp update\n0 OK\n")
        elif re.fullmatch(r"[A-Za-z0-9.-]+", name):
            self._raw(200, "OK", "", "ntp update\n0 OK\n")
        else:
            self._raw(200, "OK", "", "ntp update\n1 FAIL invalid ServerName: %s\n" % name)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
