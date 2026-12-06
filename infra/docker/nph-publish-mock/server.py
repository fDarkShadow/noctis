#!/usr/bin/env python3
"""nph-publish mock — HTTP PUT publishing CGI (CVE-1999-1177).

NPH_PUBLISH_MODE:
  vuln      /cgi-bin/nph-publish.cgi runs behind a server that parses its
            output (non-NPH install) and answers a GET with HTTP 200 and the
            script's short notice page; any other name is a 404.
  bare      /scripts/nph-publish (original name, no extension) runs and, as
            a non-parsed-header script that only handles PUT, refuses GET
            with HTTP 405; any other name is a 404.
  badreq    /cgi-bin/nph-publish (no extension) runs and writes its own
            "400 Bad Request" status line for a GET; any other name is a 404.
  waf       the script is not installed; every *.cgi request matching an old
            CGI signature gets a 200 "Request Rejected" firewall page, other
            names a 404 — the feed must not report it.
  source    /cgi-bin/nph-publish.cgi is served as a plain file (no CGI
            execution): HTTP 200, text/plain, the Perl source — the feed must
            not report it.
  catchall  the script is not installed, but every path answers HTTP 200 with
            a page that echoes the requested URL (soft-404) — proves the
            random sibling control suppresses the finding.
  patched   script removed: plain 404 everywhere.

PUT (the traversal itself) is deliberately not implemented: the feed never
sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("NPH_PUBLISH_MODE", "patched")

NOTICE = (
    "<HTML><HEAD><TITLE>nph-publish</TITLE></HEAD>\n"
    "<BODY><H1>Bad request</H1>\n"
    "<P>This script accepts documents published with the PUT method only.</P>\n"
    "</BODY></HTML>\n"
)

SOURCE = (
    "#!/usr/local/bin/perl\n"
    "# nph-publish -- accept documents uploaded with the PUT method\n"
    "$ENV{'REQUEST_METHOD'} eq 'PUT' || &error_request;\n"
)


def not_found(path):
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY>\n"
        "<H1>Not Found</H1>\nThe requested URL %s was not found on this server.<P>\n"
        "</BODY></HTML>\n" % path
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.6 (Unix)"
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
        if MODE == "vuln" and path == "/cgi-bin/nph-publish.cgi":
            self._send(200, NOTICE)
        elif MODE == "bare" and path == "/scripts/nph-publish":
            self._send(405, NOTICE)
        elif MODE == "badreq" and path == "/cgi-bin/nph-publish":
            self._send(400, NOTICE)
        elif MODE == "waf" and "nph-publish" in path:
            self._send(200, "<html><head><title>Request Rejected</title></head><body>"
                            "The requested URL was rejected. Please consult with your "
                            "administrator.<br><br>Your support ID is: 1234567890</body></html>\n")
        elif MODE == "source" and path == "/cgi-bin/nph-publish.cgi":
            self._send(200, SOURCE, ct="text/plain")
        elif MODE == "catchall":
            self._send(200, "<HTML><BODY>Page %s</BODY></HTML>\n" % path)
        else:
            self._send(404, not_found(path))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
