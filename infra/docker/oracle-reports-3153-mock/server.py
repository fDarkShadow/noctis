#!/usr/bin/env python3
"""Mock for Oracle Reports rwservlet PARSEQUERY key-map credential disclosure
(CVE-2012-3153).

  /reports/rwservlet/showmap
      vuln + patched: HTTP 200 with the "Reports Servlet Key Map" page, one
               <SPAN class=OraInstructionText>key</SPAN> per cgicmd.dat key
               map. The page is served in both modes so the feed's key-map
               parsing and loop run on the TN host too.
  /reports/rwservlet/parsequery?<key>
      vuln   : HTTP 200 with the expanded key map. "orqa" has no userid;
               "repdb" carries userid=<user>/<password>@<db> — the database
               credentials the bug discloses.
      patched: HTTP 403 with the REP-52262 "diagnostic output is disabled"
               error, so no key map (and no credential) is ever expanded.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("ORACLE_REPORTS_MODE", "patched") == "vuln"

KEYMAPS = {
    "orqa": "report=breakb.rdf destype=cache desformat=html server=rep_wls_reports",
    "repdb": "report=emp.rdf destype=cache desformat=PDF "
             "userid=reports_app/Rp0rtS3cret@ORCLPDB server=rep_wls_reports",
}

SHOWMAP_PAGE = (
    "<HTML><HEAD><TITLE>Reports Servlet Key Map</TITLE></HEAD><BODY>\n"
    "<TABLE SUMMARY=\"Key Map\">\n"
    + "".join("<TR><TD><SPAN class=OraInstructionText>%s </SPAN></TD></TR>\n" % k
              for k in KEYMAPS)
    + "</TABLE></BODY></HTML>"
)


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
        url = urlsplit(self.path)
        path = url.path.lower()
        if path == "/reports/rwservlet/showmap":
            self._send(200, SHOWMAP_PAGE)
        elif path == "/reports/rwservlet/parsequery":
            if not VULN_MODE:
                self._send(403, "<HTML><BODY>REP-52262: Diagnostic output is "
                                "disabled.</BODY></HTML>")
                return
            value = KEYMAPS.get(url.query)
            if value is None:
                self._send(200, "<HTML><BODY>REP-52251: Cannot find key "
                                "%s in the key map file.</BODY></HTML>" % url.query[:64])
            else:
                self._send(200, "<HTML><BODY><PRE>%s</PRE></BODY></HTML>" % value)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
