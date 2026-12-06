#!/usr/bin/env python3
# Mock for WSO2 Carbon unauthenticated arbitrary file upload (CVE-2022-29464).
#
# Pure string-simulation — NO subprocess / os.system / exec, NO real file
# written to a webroot. Uploaded parts are kept in an in-memory dict.
#
#   vuln     : /fileupload/toolsAny stores the uploaded part (keyed by the
#              basename taken from the traversal `name` field); requesting
#              /authenticationendpoint/<basename>.jsp "runs" it like Jasper:
#              the only scriptlet understood is the noctis probe
#              out.print("NOCTIS" + (A + B) + "END"), whose sum is computed,
#              and the file then deletes itself (as the probe's File.delete).
#              Like Commons FileUpload, only CRLF multipart is parsed.
#   static   : stores the upload like vuln but serves it back verbatim as
#              text (no JSP execution) — must stay clean.
#   echo     : every request answers 200 with the raw request echoed in the
#              body (honeypot / debug page, issue #2372) — must stay clean.
#   patched  : /fileupload/toolsAny requires authentication (403) and stores
#              nothing, so the retrieval path always 404s.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WSO2_MODE", "patched")
VULN_MODE = MODE in ("vuln", "static")

JSP_PROBE = re.compile(r'out\.print\("NOCTIS" \+ \((\d+) \+ (\d+)\) \+ "END"\)')

# Web-reachable directory the traversal is expected to drop files into, and
# the prefix it is served back under.
WEBAPP_MARKER = "repository/deployment/server/webapps/authenticationendpoint/"
SERVE_PREFIX = "/authenticationendpoint/"

# In-memory store simulating files that landed in the webapp directory.
STORE = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self, body=b""):
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n"
        raw = raw.encode("latin-1", "replace") + body
        self._send(200, b"<html><body><pre>" + raw + b"</pre></body></html>", "text/html")

    def do_GET(self):
        if MODE == "echo":
            self._echo()
            return
        if self.path.startswith(SERVE_PREFIX):
            base = self.path[len(SERVE_PREFIX):].split("?", 1)[0]
            if base in STORE:
                content = STORE[base]
                if MODE == "vuln" and base.endswith(".jsp"):
                    # "Execute" the probe JSP, then it deletes itself.
                    del STORE[base]
                    m = JSP_PROBE.search(content)
                    out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2))) if m else ""
                    self._send(200, out, "text/html")
                    return
                self._send(200, content)
                return
            self._send(404, "Not found")
            return
        if self.path == "/" or self.path == "/carbon/":
            self._send(200, "WSO2 Carbon Management Console")
            return
        self._send(404, "Not found")

    def do_POST(self):
        if self.path.startswith("/fileupload"):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            raw = body.decode("utf-8", errors="replace")

            if MODE == "echo":
                self._echo(body)
                return

            if not VULN_MODE:
                # Patched: the fileupload endpoint requires authentication and
                # rejects the unauthenticated multipart write outright.
                self._send(403, "Forbidden")
                return

            # Vulnerable: parse the multipart part, honour the traversal in the
            # `name` field, and stash the inert content keyed by basename.
            m_name = re.search(r'name="([^"]+)"', raw)
            if not m_name or WEBAPP_MARKER not in m_name.group(1):
                self._send(400, "Bad upload")
                return
            base = m_name.group(1).rsplit("/", 1)[-1]

            # Content = bytes between the part header block and the closing
            # boundary. CRLF only, as Commons FileUpload requires.
            split = raw.split("\r\n\r\n", 1)
            if len(split) < 2 or "\r\n--" not in split[1]:
                self._send(500, "Processing of multipart/form-data request failed")
                return
            content = split[1].rsplit("\r\n--", 1)[0]

            STORE[base] = content
            self._send(200, "NOCTIS_WSO2_CONFIRMED upload stored")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
