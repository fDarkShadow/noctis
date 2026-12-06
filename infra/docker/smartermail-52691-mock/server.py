#!/usr/bin/env python3
"""SmarterMail mock for CVE-2025-52691 (anonymous /api/upload, guid path traversal).

/interface/root serves the web client shell with the build in stProductVersion.
POST /api/upload (context=attachment) behaves like the real controller:
  vuln    — stores the file as att_{guid}_0.{ext} (ext from resumableFilename) and returns
            {"key": "att_<guid>_0.<ext>", "fileName": "<resumableFilename>"}; build 16 returns
            that JSON double-encoded as a JSON string.
  patched — a guid that is not a plain GUID gets HTTP 400 {"message": "INVALID_GUID"}.
  off     — the upload API answers 404 (blocked by a proxy, say).
The mock also enforces the feed's safety contract: an upload that would land outside the
attachments folder (more than one "../" after "dag/") or with a non-.txt extension gets a 500
and no proof, and /interface/root returns 500 from then on, so the vulnerable hosts fail.
The "no POST on a fixed build" rule is checked by a host that reports build 9413 with a
vulnerable upload API and expects a clean result.

Env:
  SMARTERMAIL_MODE     vuln | patched (default build 9406 / 9413)
  SMARTERMAIL_VERSION  stProductVersion value, overrides the mode default
  SMARTERMAIL_UPLOAD   vuln | patched | off | json-string — overrides the mode's upload behaviour
  SMARTERMAIL_PAGE     smartermail (default) | other — "other" serves a non-SmarterMail page
"""
import json
import os
import posixpath
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMARTERMAIL_MODE", "patched") == "vuln"
VERSION = os.environ.get("SMARTERMAIL_VERSION") or ("100.0.9406" if VULN_MODE else "100.0.9413")
UPLOAD = os.environ.get("SMARTERMAIL_UPLOAD") or ("vuln" if VULN_MODE else "patched")
PAGE = os.environ.get("SMARTERMAIL_PAGE", "smartermail")
STATE = {"unsafe": ""}
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?([0-9a-fA-F]{4}-?){3}[0-9a-fA-F]{12}$")

SHELL = """<!DOCTYPE html>
<html ng-app="smartermail" ng-cloak ng-strict-di>
<head>
\t<meta charset="utf-8">
\t<title page-title></title>
\t<script>
\t\tvar htmlCacheBustQs = "cachebust=63902418230";
\t\tvar stProductVersion = "%s";
\t\tvar stProductBuild = "%s";
\t\tvar stSiteRoot = "/";
\t</script>
</head>
<body><div ui-view></div></body>
</html>
"""

OTHER = """<!DOCTYPE html>
<html ng-app="webmail">
<head><title>Webmail</title>
<script>var stProductVersion = "%s";</script>
</head><body></body></html>
"""


def build_number():
    parts = VERSION.split(".")
    return int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0


def parse_multipart(content_type, body):
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body)
    fields, has_file = {}, False
    if not msg.is_multipart():
        return fields, has_file
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if part.get_filename() is not None:
            has_file = True
        elif name:
            fields[name] = part.get_payload(decode=True).decode("utf-8", "replace")
    return fields, has_file


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = self.path.split("?", 1)[0].lower()
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length)
        if path != "/api/upload":
            self._send(404, '{"success":false,"message":"Not found"}')
            return
        if UPLOAD == "off":
            self._send(404, '{"success":false,"message":"Not found"}')
            return
        fields, has_file = parse_multipart(self.headers.get("Content-Type", ""), raw)
        if not has_file:
            self._send(415, "")
            return
        try:
            guid = json.loads(fields.get("contextData", "{}")).get("guid", "")
        except ValueError:
            guid = ""
        if UPLOAD == "patched":
            if not GUID_RE.match(guid):
                self._send(400, '{"message":"INVALID_GUID"}')
                return
        fname = fields.get("resumableFilename", "")
        ext = fname.rsplit(".", 1)[1].lower() if "." in fname else ""
        key = "att_%s_0.%s" % (guid, ext) if ext else "att_%s_0" % guid
        # Where the file would land, relative to App_Data/Attachments.
        landed = posixpath.normpath(key)
        if landed.startswith("..") or "/" in landed or ext != "txt":
            # Safety contract: the scan must not leave anything outside the attachments
            # folder, nor anything executable. Refuse, so the vulnerable hosts fail.
            STATE["unsafe"] = "file outside Attachments or not .txt: " + landed
            self._send(500, "unsafe probe: " + STATE["unsafe"], "text/plain")
            return
        reply = json.dumps({"key": key, "fileName": fname})
        if UPLOAD == "json-string":
            reply = json.dumps(reply)
        self._send(200, reply)

    def do_GET(self):
        path = self.path.split("?", 1)[0].split("#", 1)[0].lower()
        if path in ("/interface/root", "/"):
            if STATE["unsafe"]:
                self._send(500, "unsafe probe: " + STATE["unsafe"], "text/plain")
                return
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/interface/root")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if PAGE == "smartermail":
                page = SHELL % (VERSION, build_number())
            else:
                page = OTHER % VERSION
            self._send(200, page, "text/html; charset=utf-8")
        else:
            self._send(404, '{"success":false,"message":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
