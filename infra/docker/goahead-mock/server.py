#!/usr/bin/env python3
"""Mock Embedthis GoAhead web server with a dynamically linked CGI — CVE-2017-17562.

GoAhead < 3.6.5 copies every request parameter into the environment of the
forked CGI program, so glibc's dynamic linker sees LD_* variables from the
query string before the CGI's main() runs.

vuln    : /cgi-bin/index behaves like a dynamically linked CGI whose environment
          holds the request parameters:
            ?LD_DEBUG=help    → ld.so prints its LD_DEBUG help and exits
            ?LD_PRELOAD=<lib> → ld.so error "object '<lib>' from LD_PRELOAD
                                cannot be preloaded ... ignored." then the CGI
                                output (the mock never loads anything)
patched : 3.6.5 drops LD_* parameters from the CGI environment — the CGI output
          is returned unchanged.

Both modes answer `Server: GoAhead-http` and a plain homepage on `/`; every
other path is 404, so the feed has to walk its candidate list to reach the CGI.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("GOAHEAD_MODE", "patched") == "vuln"

CGI_PATH = "/cgi-bin/index"
HOME = b"<html><head><title>GoAhead</title></head><body>Device web management</body></html>\n"
CGI_OUTPUT = b"<html><body>index.cgi: status OK</body></html>\n"
SAFE_LIB = re.compile(r"^[A-Za-z0-9/._-]{1,128}$")

# glibc ld.so output for LD_DEBUG=help (elf/dl-debug / rtld.c process_dl_debug).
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


def cgi_response(query):
    """Output of the CGI process for the given query string."""
    env = parse_qs(query, keep_blank_values=True) if VULN_MODE else {}
    if env.get("LD_DEBUG", [""])[0] == "help":
        return LD_DEBUG_HELP
    lib = env.get("LD_PRELOAD", [""])[0]
    if lib:
        shown = lib if SAFE_LIB.match(lib) else "/invalid"
        err = (
            f"ERROR: ld.so: object '{shown}' from LD_PRELOAD cannot be preloaded "
            "(cannot open shared object file): ignored.\n"
        )
        return err.encode() + CGI_OUTPUT
    return CGI_OUTPUT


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
            self._send(200, cgi_response(url.query), "text/plain")
        else:
            self._send(404, "<html><body><h2>Access Error: Page Not Found</h2></body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
