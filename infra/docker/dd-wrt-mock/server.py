#!/usr/bin/env python3
"""DD-WRT httpd mock — CVE-2009-2765 (/cgi-bin/ shell metacharacter injection).

Vulnerable builds (v24-sp1, < build 12533) hand the text after /cgi-bin/ to the
shell with the client socket inherited, so `GET /cgi-bin/;cmd>&<fd>` writes the
command's output straight onto the connection's file descriptor. The mock
emulates the shell for the forms the feed sends (no real shell runs):

  echo${IFS}NOCTIS$((a-b))>&N  -> "NOCTIS<a-b>\n" written raw on the socket fd
                                   when N == DDWRT_SOCK_FD (default 6)
  id>&N                        -> uid/gid line, same rule (NASL payload shape)
  wget${IFS}-q${IFS}-O${IFS}/dev/null${IFS}<url>&
                               -> background GET of <url> after quote removal

The output is written with os.write() on the raw descriptor, like the router
does, so on HTTPS it lands inside the TLS stream as plain bytes and never
reaches the client as text — only the out-of-band path works there.

Patched builds (>= 12533) no longer run /cgi-bin/ URIs through the shell: 404,
with the raw URI echoed in the body so the TN also shows that a reflecting
server cannot satisfy the arithmetic proof.
"""
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DDWRT_MODE", "patched") == "vuln"
SOCK_FD = os.environ.get("DDWRT_SOCK_FD", "6")

ECHO_ARITH = re.compile(r"^echo\$\{IFS\}NOCTIS\$\(\((\d+)-(\d+)\)\)>&(\d+)$")
ID_CMD = re.compile(r"^id>&(\d+)$")
WGET = re.compile(r"^wget\$\{IFS\}-q\$\{IFS\}-O\$\{IFS\}/dev/null\$\{IFS\}(\S+)&$")

INDEX = (
    "<html><head><title>DD-WRT (build 9585) - Info</title></head>"
    "<body><h2>DD-WRT v24-sp1 (07/27/08) std</h2></body></html>"
)


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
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

    def _raw_fd_write(self, fd, data):
        # The shell's `>&N` only reaches the client when N is the socket fd.
        if fd == SOCK_FD:
            os.write(self.connection.fileno(), data)

    def _shell(self, cmd):
        m = ECHO_ARITH.match(cmd)
        if m:
            self._raw_fd_write(m.group(3), b"NOCTIS%d\n" % (int(m.group(1)) - int(m.group(2))))
            return
        m = ID_CMD.match(cmd)
        if m:
            self._raw_fd_write(m.group(1), b"uid=0(root) gid=0(root)\n")
            return
        m = WGET.match(cmd)
        if m:
            url = m.group(1).replace("''", "")  # shell quote removal
            threading.Thread(target=_fetch, args=(url,), daemon=True).start()

    def do_GET(self):
        # Route on the raw request line: the router does not decode the URI.
        parts = self.requestline.split(" ")
        raw = parts[1] if len(parts) >= 2 else ""
        if raw.startswith("/cgi-bin/"):
            if VULN_MODE and raw.startswith("/cgi-bin/;"):
                self._shell(raw[len("/cgi-bin/;"):])
                self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            else:
                self._send(404, "<html><body><h1>404 Not Found</h1><p>%s</p></body></html>" % raw)
        elif raw in ("/", "/Info.htm"):
            self._send(200, INDEX)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
