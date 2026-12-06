#!/usr/bin/env python3
"""Squid cachemgr.cgi mock (CVE-1999-0710).

Modes (CACHEMGR_MODE):
  vuln     — Squid 3.x–6.x cachemgr.cgi with no target restriction: really
             connects to the host/port of the query string and prints
             "connect <host>:<port>: (111) Connection refused" on failure
  legacy   — Squid 2.x wording: "connect: (111) Connection refused"
  patched  — cachemgr.conf restriction: "target <host>:<port> not allowed in
             cachemgr.conf" for anything but the listed cache
  localhost — cachemgr.conf "localhost:*": the IP is "not allowed", but
             host=localhost reaches any port (still a relay to the web server)
  static   — honeypot-like page that always shows the refused report, query
             or not (must not be reported)
The CGI is served as /cgi-bin/cachemgr.cgi (/scripts/cachemgr.cgi in legacy
mode, to exercise the second location).
"""
import errno
import html
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CACHEMGR_MODE", "patched")
PATHS = {"/scripts/cachemgr.cgi"} if MODE == "legacy" else {"/cgi-bin/cachemgr.cgi"}

HEAD = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" '
        '"http://www.w3.org/TR/html4/loose.dtd">\n')
TRAILER = ('<HR noshade size="1px">\n<ADDRESS>\nGenerated Sun, 06 Dec 2026 12:00:00 GMT, '
           'by cachemgr.cgi/{v}@mock\n</ADDRESS></BODY></HTML>\n')
VERSION = "2.2.STABLE5" if MODE == "legacy" else "6.14"


def form_page():
    return (HEAD + "<HTML><HEAD><TITLE>Cache Manager Interface</TITLE></HEAD>\n"
            "<BODY><H1>Cache Manager Interface</H1>\n"
            "<P>This is a WWW interface to the instrumentation interface\n"
            "for the Squid object cache.</P>\n"
            '<FORM METHOD="POST" ACTION="cachemgr.cgi">\n'
            '<TABLE BORDER="0" CELLPADDING="10" CELLSPACING="1">\n'
            '<TR><TH ALIGN="left">Cache Server:</TH><TD><SELECT id="server" NAME="server">\n'
            '<OPTION VALUE="localhost:3128" SELECTED>localhost</OPTION>\n'
            "</SELECT></TD></TR>\n"
            '<TR><TH ALIGN="left">Manager name:</TH><TD><INPUT NAME="user_name" ></TD></TR>\n'
            '<TR><TH ALIGN="left">Password:</TH><TD><INPUT TYPE="password" NAME="passwd" ></TD></TR>\n'
            '</TABLE><BR CLEAR="all">\n<INPUT TYPE="submit" VALUE="Continue...">\n</FORM>\n'
            + TRAILER.format(v=VERSION))


def error_page(msg):
    return (HEAD + "<HTML><HEAD><TITLE>Cache Manager Error</TITLE></HEAD>\n"
            "<BODY><H1>Cache Manager Error</H1>\n"
            f"<P>\n{html.escape(msg)}</P>\n" + TRAILER.format(v=VERSION))


def try_connect(host, port):
    """Real connect attempt, like cachemgr.cgi; returns an error string or None."""
    try:
        s = socket.create_connection((host, port), timeout=3)
    except socket.gaierror:
        return f"Unknown host: {host}\n"
    except OSError as e:
        code = e.errno or errno.ETIMEDOUT
        if MODE == "legacy":
            return f"connect: ({code}) {os.strerror(code)}\n"
        return f"connect {host}:{port}: ({code}) {os.strerror(code)}\n"
    s.close()
    return None


class Handler(BaseHTTPRequestHandler):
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
        if u.path not in PATHS:
            self._send(404, "<HTML><BODY>Not Found</BODY></HTML>")
            return
        if MODE == "static":
            self._send(200, form_page().replace(
                "</FORM>", "</FORM>\n<P>connect 127.0.0.1:1: (111) Connection refused</P>"))
            return
        q = parse_qs(u.query)
        host = q.get("host", [""])[0]
        if not host:
            self._send(200, form_page())
            return
        try:
            port = int(q.get("port", ["3128"])[0])
        except ValueError:
            port = 3128
        if MODE == "localhost" and host != "localhost":
            self._send(200, error_page(f"target {host}:{port} not allowed in cachemgr.conf\n"))
            return
        if MODE == "patched" and not (host == "localhost" and port == 3128):
            self._send(200, error_page(f"target {host}:{port} not allowed in cachemgr.conf\n"))
            return
        err = try_connect(host, port)
        if err:
            self._send(200, error_page(err))
        else:
            self._send(200, error_page(f"read: no reply from {host}:{port}\n"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
