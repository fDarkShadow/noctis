#!/usr/bin/env python3
"""D-Link DCS IP camera mock — rtpd.cgi OS command injection (CVE-2013-1599,
CORE-2013-0303; OpenVAS NVT 2014/gb_multiple_dlink_59564.nasl).

The real /var/www/cgi-bin/rtpd.cgi is a shell script:
  echo "$QUERY_STRING" | grep -vq ' ' || die "query string cannot contain spaces."
  . $conf > /dev/null 2> /dev/null
  eval "$(echo $QUERY_STRING | sed -e 's/&/ /g')"
i.e. the raw (never URL-decoded) query string, with `&` turned into spaces,
runs as a shell command line, unauthenticated.

DCS_RTPD_MODE
  vuln        eval runs; its stdout is part of the CGI reply.
  vuln_blind  eval runs but its output is swallowed (empty reply): only the
              OOB branch can confirm it.
  patched     nothing is evaluated; the CGI answers with an error that
              reflects the raw query string (HTML-escaped) — a reflector, to
              prove the in-band proof needs real shell arithmetic.

The tiny shell simulator honours exactly two inert commands, after splitting
on `;` / `|`:
  echo NOCTIS$((<a>+<b>))     -> prints NOCTIS<a+b>
  wget ... http://<url>       -> fetches the URL ($() collapsed, like sh)
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("DCS_RTPD_MODE", "patched")
EXEC = MODE in ("vuln", "vuln_blind")
ECHO = MODE == "vuln"

ECHO_CMD = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")
INDEX = ("<html><head><title>D-Link Corporation | WIRELESS INTERNET CAMERA</title></head>"
         "<body><p>Please log in.</p></body></html>\n")


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _shell(line):
    """Run `line` as eval would for the two emulated commands; return stdout."""
    out = []
    for cmd in re.split(r"[;|]", line):
        cmd = cmd.strip()
        m = ECHO_CMD.match(cmd)
        if m:
            out.append("NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))))
        elif cmd.startswith("wget "):
            u = re.search(r"http://\S+", cmd)
            if u:
                _fetch(u.group(0).replace("$()", ""))
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    server_version = "dcs-lig-httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        qs = u.query  # raw, like CGI QUERY_STRING
        if u.path in ("/", "/index.html"):
            return self._send(200, INDEX)
        if u.path == "/cgi-bin/rtpd.cgi":
            if " " in qs:
                return self._send(200, "query string cannot contain spaces.\n", "text/plain")
            if EXEC:
                out = _shell(qs.replace("&", " "))
                return self._send(200, out if ECHO else "", "text/plain")
            return self._send(400, "rtpd.cgi: invalid request '" + html.escape(qs) + "'\n",
                              "text/plain")
        return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
