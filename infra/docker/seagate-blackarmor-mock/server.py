#!/usr/bin/env python3
"""Seagate BlackArmor NAS mock — root command injection in /backupmgt/*.php
(killProcess.php: OpenVAS NVT 2014/gb_seagate_blackarmor_multiple_vulns.nasl,
CVE-2013-6922/6923/6924 advisory; localJob.php / pre_connect_check.php: CVE-2014-3206).

Every BlackArmor NAS (110/220/400/440) runs lighttpd + PHP as root and hands
unsanitised GET parameters to a shell:
  /backupmgt/killProcess.php      `session`   (the NASL's probe; output echoed)
  /backupmgt/localJob.php         `session`   (exec(), output not echoed)
  /backupmgt/pre_connect_check.php `auth_name` (exec(), output not echoed)
Seagate never shipped a fix; "patched" here is a firmware that quotes the
argument (escapeshellarg) and only reflects it back as text.

BLACKARMOR_MODE
  vuln       killProcess.php echoes the command output; the two exec() sinks
             run commands blind (wget OOB callback only).
  vuln_blind killProcess.php runs the command but prints nothing (a build that
             does not echo the output): only the OOB branch can confirm it.
  patched    nothing is executed; killProcess.php reflects the raw `session`
             value (HTML-escaped) in its reply — a reflector, to prove the
             in-band proof needs real shell arithmetic.

BLACKARMOR_SINKS  comma list of the sinks that execute in a vuln mode:
             kill, localjob, preconnect (default: all three). Lets a test prove
             each blind sink's OOB payload on its own.

The tiny shell simulator honours exactly two inert commands, after splitting
on `;` and dropping a trailing `#` comment:
  echo NOCTIS$((<a>+<b>))     -> prints NOCTIS<a+b>
  wget ... http://<url>       -> fetches the URL ($() collapsed, like sh)
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("BLACKARMOR_MODE", "patched")
EXEC = MODE in ("vuln", "vuln_blind")
ECHO_KILL = MODE == "vuln"
SINKS = set(os.environ.get("BLACKARMOR_SINKS", "kill,localjob,preconnect").split(","))

ECHO_CMD = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")
# `echo NOCTIS$((a+b)) > <name>` / `rm <name>`: a file in the /backupmgt/ web directory
# (localJob.php?session=...;echo...>file%00 — the NUL ends the command line).
REDIR_CMD = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)\s*>\s*([A-Za-z0-9_.-]+)$")
RM_CMD = re.compile(r"^rm\s+([A-Za-z0-9_.-]+)$")
FILES = {}
LOGIN = ("<html><head><title>Login to BlackArmor</title></head><body>"
         "<form action=\"/index.php/mv_system/login\" method=\"post\">"
         "Login to BlackArmor</form></body></html>\n")
NOT_FOUND = "<html><body><h1>404 - Not Found</h1></body></html>\n"


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _shell(line):
    """Run `line` as /bin/sh would for the two emulated commands; return stdout."""
    line = line.split("\x00", 1)[0].split("#", 1)[0]
    out = []
    for cmd in line.split(";"):
        cmd = cmd.strip()
        m = ECHO_CMD.match(cmd)
        r = REDIR_CMD.match(cmd)
        d = RM_CMD.match(cmd)
        if r:
            FILES[r.group(3)] = "NOCTIS%d\n" % (int(r.group(1)) + int(r.group(2)))
        elif d:
            FILES.pop(d.group(1), None)
        elif m:
            out.append("NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))))
        elif cmd.startswith("wget "):
            u = re.search(r"http://\S+", cmd)
            if u:
                _fetch(u.group(0).replace("$()", ""))
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.28"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("X-Powered-By", "PHP/5.2.13")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path
        if path in ("/", "/index.php"):
            return self._send(200, LOGIN)
        if path == "/backupmgt/killProcess.php":
            session = q.get("session", "")
            if EXEC and "kill" in SINKS:
                # system("ps | grep $session ...") — output flushed to the page
                out = _shell("ps | grep " + session)
                return self._send(200, out if ECHO_KILL else "")
            return self._send(200, "No process for session " + html.escape(session) + "\n")
        if path == "/backupmgt/localJob.php":
            if EXEC and "localjob" in SINKS:
                _shell("cat /tmp/immedLog | grep " + q.get("session", "") + " | cut -f 3")
            return self._send(200, "")
        if path == "/backupmgt/pre_connect_check.php":
            if EXEC and "preconnect" in SINKS:
                _shell("rsync -rnP /usr/sbin " + q.get("auth_name", "") + "@"
                       + q.get("server_ip", "") + "::" + q.get("alias_name", ""))
            return self._send(200, "fail")
        if path.startswith("/backupmgt/") and path[len("/backupmgt/"):] in FILES:
            return self._send(200, FILES[path[len("/backupmgt/"):]], "text/plain")
        return self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
