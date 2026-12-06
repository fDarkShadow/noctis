#!/usr/bin/env python3
"""Alchemy Eye built-in HTTP server mock — /cgi-bin ../ program execution
(CVE-2001-0871).

The real server maps /cgi-bin/<path> to a program on the disk, runs it and
returns its standard output as a text/html page. This mock "runs" net.exe
(its no-argument usage text) and ipconfig.exe; other names are 404.

ALCHEMY_MODE:
  vuln      Alchemy Eye 3.0.10 on Windows 2000: "/cgi-bin/../" and
            "/cgi-bin/NUL/../" are refused (403), "/cgi-bin/PRN/../" walks
            out of the CGI directory; system directory \\WINNT.
  nul       Alchemy Eye 2.6.19 on Windows XP: only "/cgi-bin/NUL/../" walks
            out (the plain walk and PRN are refused); system directory
            \\WINDOWS. ("vuln" uses PRN, which 2.7 to 3.0.10 still accept.)
  old       Alchemy Eye 2.0.20 on Windows XP: the plain "/cgi-bin/../" walk
            works; system directory \\WINDOWS.
  decoy     not Alchemy Eye: every path answers HTTP 200 with the net.exe
            usage text (canned page) — proves the random-name control
            suppresses the finding.
  patched   every request whose path contains ".." is refused (403).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ALCHEMY_MODE", "patched")

NET_USAGE = (
    "The syntax of this command is:\r\n\r\n\r\n"
    "NET [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\r\n"
    "      HELPMSG | LOCALGROUP | NAME | PAUSE | PRINT | SEND | SESSION |\r\n"
    "      SHARE | START | STATISTICS | STOP | TIME | USE | USER | VIEW ]\r\n\r\n"
)

IPCONFIG = (
    "\r\nWindows 2000 IP Configuration\r\n\r\n"
    "Ethernet adapter Local Area Connection:\r\n\r\n"
    "        Connection-specific DNS Suffix  . : \r\n"
    "        IP Address. . . . . . . . . . . . : 10.0.0.12\r\n"
    "        Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
    "        Default Gateway . . . . . . . . . : 10.0.0.1\r\n"
)

PROGRAMS = {"net.exe": NET_USAGE, "ipconfig.exe": IPCONFIG}

# (version, system directory, CGI prefixes that walk out of /cgi-bin)
PROFILES = {
    "vuln": ("3.0.10", "WINNT", ("/cgi-bin/PRN/",)),
    "nul": ("2.6.19", "WINDOWS", ("/cgi-bin/NUL/",)),
    "old": ("2.0.20", "WINDOWS", ("/cgi-bin/",)),
    "patched": ("3.0.10", "WINNT", ()),
    "decoy": ("3.0.10", "WINNT", ()),
}


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Alchemy Eye/" + PROFILES.get(MODE, PROFILES["patched"])[0]

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("MIME-version", "1.0")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _run(self, path):
        """Resolve a /cgi-bin path that walked out to <windir>/system32/<prog>."""
        _, windir, prefixes = PROFILES.get(MODE, PROFILES["patched"])
        for prefix in prefixes:
            if not path.startswith(prefix):
                continue
            rest = path[len(prefix):]
            m = re.fullmatch(r"(?:\.\./)+([A-Za-z]+)/system32/([A-Za-z0-9_.]+)", rest)
            if m and m.group(1).upper() == windir:
                return PROGRAMS.get(m.group(2).lower())
            return None
        return None

    def do_GET(self):
        # Route on the raw request line: self.path keeps "../" as sent.
        path = self.requestline.split(" ")[1].partition("?")[0] if " " in self.requestline else self.path
        if MODE == "decoy":
            self._send(200, NET_USAGE)
            return
        if ".." in path:
            out = self._run(path)
            if out is None and not any(path.startswith(p) for p in PROFILES.get(MODE, PROFILES["patched"])[2]):
                self._send(403, "Forbidden", ct="text/plain")
            elif out is None:
                self._send(404, "Not Found", ct="text/plain")
            else:
                self._send(200, out)
            return
        if path in ("/", "/index.html"):
            self._send(200, "<html><head><title>Alchemy Eye</title></head>"
                            "<body><h1>Alchemy Eye</h1><p>Monitored servers</p></body></html>")
        else:
            self._send(404, "Not Found", ct="text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
