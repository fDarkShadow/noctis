#!/usr/bin/env python3
"""Cobalt RaQ 2/3 web server mock — cgiwrap (CVE-1999-1530, CVE-2000-0431).

The error page is rebuilt from cgiwrap's own source (msgs.c
MSG_HTML_Header / MSG_Info, fetch.c "Couldn't find user and script name"):
cgiwrap called with no user/script prints it through Apache as HTTP 200.

CGIWRAP_MODE:
  vuln      /cgi-bin/cgiwrap answers the "CGIWrap Error" page; any other
            name is an Apache 404.
  quiet     cgiwrap built with CONF_QUIET_ERRORS and mapped at /cgiwrap
            (web root): the short "Error executing script" page.
  raq       RaQ layout: cgiwrap reached through the /cgiwrapDir/ ScriptAlias.
  honeypot  every path answers HTTP 200 with the same "CGIWrap Error" page
            (proves the random sibling control suppresses the finding).
  patched   cgiwrap removed: plain Apache 404 everywhere.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CGIWRAP_MODE", "patched")


def cgiwrap_page(host, port, quiet=False):
    msg = "Error executing script" if quiet else \
        "Couldn't find user and script name, check your URL."
    text = "There was an error executing the script." if quiet else msg
    page = (
        "<HTML>\n<HEAD>\n"
        "<TITLE>CGIWrap Error: %s</TITLE>\n"
        "<CENTER><H2>CGIWrap Error: %s</H2></CENTER>\n"
        "<HR><p></HEAD><BODY>\n%s"
        "<P>\n<DL>\n<DT><B>Server Data:</B>\n<P>\n"
        "<DD><B>Server Administrator/Contact</B>: admin@raq.example\n"
    ) % (msg, msg, text)
    if not quiet:
        page += (
            "<DD><B>Server Name</B>: %s\n"
            "<DD><B>Server Port</B>: %s\n"
            "<DD><B>Server Protocol</B>: HTTP/1.0\n"
        ) % (host, port)
    page += (
        "</DL>\n<P>\n<DL>\n<DT><B>Request Data:</B>\n<P>\n"
        "<DD><B>Request Method</B>: GET\n"
        "</DL>\n\n</BODY></HTML>\n"
    )
    return page


def not_found(path):
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY>\n"
        "<H1>Not Found</H1>\nThe requested URL %s was not found on this server.<P>\n"
        "</BODY></HTML>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.6 (Unix) (Cobalt)"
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
        path = self.path.partition("?")[0]
        host = (self.headers.get("Host") or "localhost").split(":")[0]
        port = self.server.server_address[1]
        if MODE == "vuln" and path == "/cgi-bin/cgiwrap":
            self._send(200, cgiwrap_page(host, port))
        elif MODE == "quiet" and path == "/cgiwrap":
            self._send(200, cgiwrap_page(host, port, quiet=True))
        elif MODE == "raq" and path == "/cgiwrapDir/cgiwrap":
            self._send(200, cgiwrap_page(host, port))
        elif MODE == "honeypot":
            self._send(200, cgiwrap_page(host, port))
        else:
            self._send(404, not_found(path))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
