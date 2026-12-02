#!/usr/bin/env python3
"""Adobe Experience Manager / Apache Sling POST servlet mock — CVE-2016-0956.

vuln:    an anonymous :operation=delete with a wildcard :applyTo=/etc/* on
         /libs/granite/core/content/login.html answers the Sling HTML error page
         (HTTP 500) whose ChangeLog lists every /etc child node it walked.
         The feed's commit-time safety fuse (:applyTo on the mandatory jcr:content
         of favicon.ico) must be present: without it the mock answers 200 as if
         the deletion had been committed, so a feed that dropped the fuse fails.
patched: same request answers the Sling error page with HTTP 403 and an empty
         ChangeLog — what a current Apache Sling returns (checked on Sling 12).
Both modes serve the fuse node: favicon.ico.json says nt:file and
.../favicon.ico/jcr:content answers 200 image/x-icon.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("AEM_MODE", "patched") == "vuln"

LOGIN_PATH = "/libs/granite/core/content/login.html"
FUSE_PATH = "/libs/granite/core/content/login/favicon.ico/jcr:content"
FUSE_META = "/libs/granite/core/content/login/favicon.ico.json"
ETC_CHILDREN = ["blueprints", "cloudservices", "designs", "dam", "replication", "workflow"]

PAGE = """<html>
<head>
    <title>Error while processing {path}</title>
</head>
    <body>
    <h1>Error while processing {path}</h1>
    <table>
        <tbody>
            <tr>
                <td>Status</td>
                <td><div id="Status">{status}</div></td>
            </tr>
            <tr>
                <td>Message</td>
                <td><div id="Message">{message}</div></td>
            </tr>
            <tr>
                <td>Location</td>
                <td><a href="{path}" id="Location">{path}</a></td>
            </tr>
            <tr>
                <td>Parent Location</td>
                <td><a href="/libs/granite/core/content" id="ParentLocation">/libs/granite/core/content</a></td>
            </tr>
            <tr>
                <td>Path</td>
                <td><div id="Path">{path}</div></td>
            </tr>
            <tr>
                <td>Referer</td>
                <td><a href="" id="Referer"></a></td>
            </tr>
            <tr>
                <td>ChangeLog</td>
                <td><div id="ChangeLog">{changelog}</div></td>
            </tr>
        </tbody>
    </table>
    <p><a href="">Go Back</a></p>
    <p><a href="{path}">Modified Resource</a></p>
    <p><a href="/libs/granite/core/content">Parent of Modified Resource</a></p>
    </body>
</html>
"""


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == FUSE_META:
            self._send(200, '{"jcr:primaryType":"nt:file","jcr:createdBy":"admin"}',
                       "application/json;charset=utf-8")
        elif path == FUSE_PATH:
            self._send(200, b"\x00\x00\x01\x00", "image/x-icon")
        elif path == LOGIN_PATH:
            self._send(200, "<html><body><form id=\"login\">AEM Sign In</form></body></html>",
                       "text/html;charset=utf-8")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if self.path.split("?")[0] != LOGIN_PATH:
            self._send(404, "Not found")
            return
        form = parse_qs(raw, keep_blank_values=True)
        op = form.get(":operation", [""])[0]
        apply_to = form.get(":applyTo", [])
        if op != "delete" or not apply_to:
            self._send(200, "<html><body>AEM Sign In</body></html>", "text/html;charset=utf-8")
            return
        if not VULN_MODE:
            msg = "DeleteOperation request cannot include any selectors, extension or suffix"
            self._send(403, PAGE.format(path=LOGIN_PATH, status=403, message=msg,
                                        changelog="&lt;pre&gt;&lt;/pre&gt;"),
                       "text/html;charset=utf-8")
            return
        entries = []
        for target in apply_to:
            if target == "/etc/*":
                entries += [f"/etc/{c}" for c in ETC_CHILDREN]
            else:
                entries.append(target)
        changelog = "&lt;pre&gt;" + "".join(
            f"deleted(&quot;{e}&quot;);&lt;br/&gt;" for e in entries) + "&lt;/pre&gt;"
        if FUSE_PATH in apply_to:
            # mandatory jcr:content removed -> save fails, ChangeLog still rendered
            status, msg = 500, ("javax.jcr.nodetype.ConstraintViolationException: OakConstraint0025: "
                                "/libs/granite/core/content/login/favicon.ico[[nt:file]]: "
                                "Mandatory child node jcr:content not found in a new node")
        else:
            # no fuse: an over-privileged anonymous session would have committed the delete
            status, msg = 200, "Content modified " + LOGIN_PATH
        self._send(status, PAGE.format(path=LOGIN_PATH, status=status, message=msg,
                                       changelog=changelog), "text/html;charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
