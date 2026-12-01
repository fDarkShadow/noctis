#!/usr/bin/env python3
"""Mock Embedthis GoAhead web server with a dynamically linked CGI — CVE-2017-17562.

GoAhead < 3.6.5 copies every request parameter into the environment of the
forked CGI program, so the CGI's dynamic linker sees LD_* variables from the
query string before main() runs. Like real GoAhead (websCgiGatherOutput), the
mock writes its own status line and headers, then the CGI's raw stdout, which
normally starts with the CGI's own headers. The CGI's stderr is not returned
(launchCgi only redirects stdin and stdout).

vuln    : /cgi-bin/index behaves like a dynamically linked CGI whose environment
          holds the request parameters:
            ?LD_TRACE_LOADED_OBJECTS=1 → ld.so prints the library list and
                                         exits (glibc and uClibc)
            ?LD_DEBUG=help             → ld.so prints its LD_DEBUG help and
                                         exits (glibc only; uClibc ignores it)
          GOAHEAD_LIBC=uclibc (container_env) switches to a uClibc device.
patched : 3.6.5 keeps request parameters out of the CGI's LD_* environment —
          the CGI output is returned unchanged.

Both modes answer `Server: GoAhead-http` and a plain homepage on `/`; every
other path is 404, so the feed has to walk its candidate list to reach the CGI.
"""
import os
import random
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("GOAHEAD_MODE", "patched") == "vuln"
UCLIBC = os.environ.get("GOAHEAD_LIBC", "glibc") == "uclibc"

CGI_PATH = "/cgi-bin/index"
HOME = b"<html><head><title>GoAhead</title></head><body>Device web management</body></html>\n"
CGI_STDOUT = b"Content-Type: text/html\n\n<html><body>index.cgi: status OK</body></html>\n"

# glibc ld.so output for LD_DEBUG=help (rtld.c process_dl_debug, on stdout).
LD_DEBUG_HELP = b"""Valid options for the LD_DEBUG environment variable are:

  libs        display library search paths
  reloc       display relocation processing
  files       display progress for input file
  symbols     display symbol table processing
  bindings    display information about symbol binding
  versions    display version dependencies
  scopes      display scope information
  all         all previous options combined
  statistics  display relocation statistics
  unused      determined unused DSOs
  help        display this help message and exit

To direct the debugging output into a file instead of standard output
a filename can be specified using the LD_DEBUG_OUTPUT environment variable.
"""


def ld_trace():
    """ld.so LD_TRACE_LOADED_OBJECTS output (addresses vary per run, ASLR)."""
    if UCLIBC:
        base = random.randrange(0x2AAA8000, 0x2AB00000, 0x1000)
        return (
            f"\tlibc.so.0 => /lib/libc.so.0 (0x{base + 0x10000:08x})\n"
            f"\tld-uClibc.so.0 => /lib/ld-uClibc.so.0 (0x{base:08x})\n"
        ).encode()
    base = random.randrange(0x7F0000000000, 0x7FFF00000000, 0x1000)
    return (
        f"\tlinux-vdso.so.1 (0x{base + 0x200000:016x})\n"
        f"\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x{base:016x})\n"
        f"\t/lib64/ld-linux-x86-64.so.2 (0x{base + 0x220000:016x})\n"
    ).encode()


def cgi_stdout(query):
    """stdout of the CGI process for the given query string."""
    env = parse_qs(query, keep_blank_values=True) if VULN_MODE else {}
    if env.get("LD_TRACE_LOADED_OBJECTS", [""])[0]:
        return ld_trace()
    if not UCLIBC and env.get("LD_DEBUG", [""])[0] == "help":
        return LD_DEBUG_HELP
    return CGI_STDOUT


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "GoAhead-http"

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

    def _send_cgi(self, stdout):
        # GoAhead's own headers, then the CGI's raw stdout (no blank line of ours).
        self.send_response(200)
        self.send_header("Pragma", "no-cache")
        self.send_header("Cache-Control", "no-cache")
        self.flush_headers()
        self.wfile.write(stdout)
        self.close_connection = True

    def _drain(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 1 << 20))

    def do_GET(self):
        self._drain()
        url = urlsplit(self.path)
        if url.path in ("/", "/index.html"):
            self._send(200, HOME)
        elif url.path == CGI_PATH:
            self._send_cgi(cgi_stdout(url.query))
        else:
            self._send(404, "<html><body><h2>Access Error: Page Not Found</h2></body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
