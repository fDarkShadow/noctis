#!/usr/bin/env python3
"""Mock for CVE-2013-7179 — Seowon Intech router /cgi-bin/diagnostic.cgi ping_ipaddr
unauthenticated command execution (thttpd 2.25b).

vuln:        GET/POST /cgi-bin/diagnostic.cgi?select_mode_ping=on&ping_ipaddr=<x>&...
             runs `ping -c <ping_count> <x>` through the shell without credentials.
             Like the real thttpd CGI, the shell output is written BEFORE the CGI's own
             `Content-type:` header, so the raw reply is
             `HTTP/1.0 200 OK` + server headers + shell output + `Content-type: ...` +
             blank line + HTML. The shell is emulated (no real command runs): the first
             `;`-separated part is the ping, the others may be `echo` commands whose
             argument holds `expr A + B` in backticks and/or `$((A+B))`, both evaluated
             as integer sums. The page also reflects ping_ipaddr (HTML-escaped).
vuln_noexpr: same, but BusyBox without the expr applet: only the `$((...))` form yields
             the sum — exercises the feed's second request.
patched:     ping_ipaddr must be a dotted IPv4 address; anything else is refused with an
             "Invalid IP address" page that still reflects the value (HTML-escaped), so
             the TN also proves that a reflecting page does not match.
Every other path answers a plain 404, like thttpd.
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SEOWON_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_noexpr")
HAS_EXPR = MODE == "vuln"

SERVER = "thttpd/2.25b 29dec2003"
EXPR_RE = re.compile(r"`expr\s+(\d+)\s*\+\s*(\d+)`")
ARITH_RE = re.compile(r"\$\(\((\d+)\s*\+\s*(\d+)\)\)")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def ping_output(target):
    return ("PING {0} ({0}): 0 data bytes\n\n"
            "--- {0} ping statistics ---\n"
            "1 packets transmitted, 1 packets received, 0% packet loss\n").format(target)


def fake_shell(ipaddr):
    """Emulate `ping -c 1 <ipaddr>`: first part is the ping, then `echo` commands."""
    parts = ipaddr.split(";")
    out = []
    ping_args = parts[0].split()
    out.append(ping_output(ping_args[-1] if ping_args else "127.0.0.1"))
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        if part.startswith("echo ") or part == "echo":
            arg = part[5:]
            if HAS_EXPR:
                arg = EXPR_RE.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg)
            else:
                arg = EXPR_RE.sub("", arg)  # "sh: expr: not found" goes to stderr
            arg = ARITH_RE.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg)
            out.append(arg + "\n")
        # any other command: "sh: x: not found" on stderr, nothing on stdout
    return "".join(out)


def page(ipaddr, result):
    return ("<html><head><title>Diagnostic</title></head><body>\n"
            "<form action=\"/cgi-bin/diagnostic.cgi\" method=\"post\">\n"
            "<input type=\"text\" name=\"ping_ipaddr\" value=\"" + escape(ipaddr) + "\">\n"
            "<select name=\"ping_count\"><option>1</option><option>2</option>"
            "<option>3</option><option selected>4</option></select>\n"
            "<p>" + result + "</p>\n</form></body></html>\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _raw(self, cgi_output):
        """thttpd non-nph CGI: status line + server headers, then the CGI output as-is."""
        head = ("HTTP/1.0 200 OK\r\nServer: %s\r\nConnection: close\r\n" % SERVER)
        self.wfile.write(head.encode() + cgi_output.encode("latin-1", "replace"))

    def _not_found(self):
        body = b"<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY><H2>404 Not Found</H2></BODY></HTML>\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _diagnostic(self, query):
        q = parse_qs(query, keep_blank_values=True)
        ipaddr = q.get("ping_ipaddr", [""])[0]
        if not ipaddr or q.get("select_mode_ping", [""])[0] != "on":
            self._raw("Content-type: text/html\n\n" + page("", ""))
            return
        if VULN_MODE:
            self._raw(fake_shell(ipaddr) + "Content-type: text/html\n\n" + page(ipaddr, "Ping done"))
            return
        if IPV4_RE.match(ipaddr):
            self._raw("Content-type: text/html\n\n" + page(ipaddr, "<pre>" + escape(ping_output(ipaddr)) + "</pre>"))
            return
        self._raw("Content-type: text/html\n\n" + page(ipaddr, "Invalid IP address: " + escape(ipaddr)))

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/cgi-bin/diagnostic.cgi":
            if self.command == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("latin-1") if length else ""
                query = query + "&" + body if query else body
            self._diagnostic(query)
            return
        self._not_found()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
