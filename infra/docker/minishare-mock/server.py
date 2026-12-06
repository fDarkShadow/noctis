#!/usr/bin/env python3
"""MiniShare (Windows HTTP file-sharing server) mock.

GET / returns the file-list page as MiniShare's sendlist()/send_sig() build it
(server.c): HTTP/1.1 200 with only a Content-Type header, no Content-Length,
the server name as <title>, the owner's motd, the file table and the
`<p class="versioninfo">` footer, then the connection is closed.

MINISHARE_MODE     vuln (default footer "MiniShare 1.4.1") | patched ("MiniShare 1.4.2")
MINISHARE_VERSION  overrides the footer version text (e.g. "1.4.0 preview (Nov 26 2004)")
MINISHARE_NAME     servername= setting shown in <title> (default "MiniShare")

The motd always mentions "MiniShare 1.4.1" so a check reading the whole page
instead of the footer would flag the patched hosts.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MINISHARE_MODE", "patched") == "vuln"
VERSION = os.environ.get("MINISHARE_VERSION") or ("1.4.1" if VULN_MODE else "1.4.2")
NAME = os.environ.get("MINISHARE_NAME", "MiniShare")

DOCTYPE = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" '
           '"http://www.w3.org/TR/html4/loose.dtd">')
LINKCSS = '<link rel="stylesheet" href="/minishare.css" type="text/css">'
MOTD = ("<h1>You have reached my MiniShare server</h1>\r\n\r\n"
        "<p>Here's the list of my shared files (moved here from my old "
        "MiniShare 1.4.1 box):</p>\r\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _raw(self, data):
        self.wfile.write(data.encode())
        self.close_connection = True

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            page = (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                f"{DOCTYPE}\r\n<html>\r\n<head>\r\n{LINKCSS}\r\n<title>{NAME}</title>\r\n"
                "</head>\r\n<body>\n"
                f"{MOTD}"
                '<p><table class="filelist">\r\n'
                '<tr><td class="filename"><a href="/notes.txt">notes.txt</a></td>'
                '<td class="filedate">2004-11-02 10:14</td><td class="filesize">1.2 kB</td></tr>\r\n'
                '<tr><td class="total" colspan="2">Total: 1 files</td>'
                '<td class="totalsize">1.2 kB</td></tr>\r\n</table>\r\n'
                '<hr><p class="versioninfo"><a href="http://minishare.sourceforge.net/">'
                f"MiniShare {VERSION}</a> at 192.168.1.10 port 80.</p>\r\n</body></html>"
            )
            self._raw(page)
        elif path == "/minishare.css":
            self._raw("HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nbody { font-family: sans-serif; }\r\n")
        else:
            self._raw(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n"
                f"{DOCTYPE}\r\n<html><head>{LINKCSS}<title>404 Not Found</title></head>"
                "<body><h1>404 Not Found</h1></body>"
            )

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
