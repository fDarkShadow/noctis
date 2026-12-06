#!/usr/bin/env python3
# Mock for CVE-2016-0792 — Jenkins XStream deserialization of groovy.util.Expando /
# org.codehaus.groovy.runtime.MethodClosure through POST /createItem (SECURITY-247).
#
# POST /createItem?name=<job> with an XML body makes Jenkins write the body to
# jobs/<job>/config.xml and read it back with XStream (hudson.XmlFile.read). On the
# vulnerable releases (mainline <= 1.649, LTS <= 1.642.1) nothing stops XStream from
# rebuilding a HashMap whose key is an Expando with a "hashCode" MethodClosure: putting
# the key into the map calls ProcessBuilder.start() on an attacker-built ProcessBuilder.
# The load fails, Jenkins deletes the job directory and the /oops error page prints the
# whole exception chain HTML-escaped (escape-by-default jelly), so for a program that
# does not exist the page carries
#   java.io.IOException: Cannot run program &quot;<program>&quot;: error=2, No such file or directory
# 1.650 / 1.642.2 register BlacklistedTypesConverter, which refuses the Expando with
#   ConversionException: Refusing to unmarshal groovy.util.Expando for security reasons
# before anything runs. The vulnerable reply text is what XStream 1.4.7 + groovy-all
# 1.8.9 (the libraries Jenkins 1.642.x ships) throw on a real JVM for the same body.
#
# Modes (env):
#   JENKINS0792_MODE = vuln (X-Jenkins 1.642.1) | patched (X-Jenkins 1.650)
#   JENKINS0792_AUTH = anon (default, security off: anonymous may create jobs — the
#                      Jenkins 1.x default) | required (anonymous gets 403; HTTP Basic
#                      noctis:noctis-pass or noctis:<API token> is accepted)
#   JENKINS0792_CSRF = off (default) | on (crumb issuer enabled: POST needs a valid
#                      ".crumb" header obtained from /crumbIssuer/api/xml)
import base64
import html
import os
import re
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("JENKINS0792_MODE", "patched") == "vuln"
AUTH_REQUIRED = os.environ.get("JENKINS0792_AUTH", "anon") == "required"
CSRF_ON = os.environ.get("JENKINS0792_CSRF", "off") == "on"

VERSION = "1.642.1" if VULN_MODE else "1.650"
USER = "noctis"
SECRETS = {"noctis-pass", "0123456789abcdef0123456789abcdef"}
CRUMB_FIELD = ".crumb"
CRUMB = "5d41402abc4b2a76b9719d911017c592"

OOPS_HEAD = (
    "<!DOCTYPE html><html><head><title>Jenkins</title></head><body>"
    "<div id=\"main-panel\"><h1 style=\"text-align: center\">"
    "<img src=\"/static/0b6e3a3b/images/rage.png\" height=\"179\" width=\"154\"/> "
    "<span style=\"font-size:50px\">&nbsp;Oops!</span></h1>"
    "<div id=\"error-description\"><p>A problem occurred while processing the request.</p>"
    "<h2>Stack trace</h2><pre style=\"margin:2em; clear:both\">"
)
OOPS_TAIL = "</pre></div></div></body></html>"


def oops(trace):
    return OOPS_HEAD + html.escape(trace, quote=True) + OOPS_TAIL


def load_trace(job, cause):
    return (
        "java.io.IOException: Unable to read /var/jenkins_home/jobs/%s/config.xml\n"
        "\tat hudson.XmlFile.read(XmlFile.java:144)\n"
        "\tat hudson.model.Items.load(Items.java:326)\n"
        "\tat hudson.model.ItemGroupMixIn$4.call(ItemGroupMixIn.java:271)\n"
        "\tat hudson.model.ItemGroupMixIn.createProjectFromXML(ItemGroupMixIn.java:269)\n"
        "\tat hudson.model.ItemGroupMixIn.createTopLevelItem(ItemGroupMixIn.java:202)\n"
        "\tat jenkins.model.Jenkins.doCreateItem(Jenkins.java:3233)\n"
        "Caused by: %s\n" % (job, cause)
    )


def expando_command(body):
    """Program of the ProcessBuilder a hashCode MethodClosure starts, else None."""
    if "groovy.util.Expando" not in body or "org.codehaus.groovy.runtime.MethodClosure" not in body:
        return None
    if not re.search(r"<string>\s*hashCode\s*</string>", body):
        return None
    if not re.search(r"<method>\s*start\s*</method>", body):
        return None
    m = re.search(r'<owner\s+class="java\.lang\.ProcessBuilder"\s*>\s*<command>\s*<string>([^<]*)</string>', body)
    return html.unescape(m.group(1)) if m else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Jenkins", VERSION)
        self.send_header("X-Hudson", "1.395")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authenticated(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            user, _, secret = base64.b64decode(h[6:]).decode().partition(":")
        except Exception:
            return False
        return user == USER and secret in SECRETS

    def _forbidden(self):
        self._send(403, "<html><body>Authentication required<!-- You are authenticated as: anonymous --></body></html>",
                   extra={"X-You-Are-Authenticated-As": "anonymous"})

    def do_GET(self):
        url = urlsplit(self.path)
        authed = self._authenticated()
        if url.path == "/crumbIssuer/api/xml":
            if not CSRF_ON:
                return self._send(404, "<html><body>Not Found</body></html>")
            if AUTH_REQUIRED and not authed:
                return self._forbidden()
            return self._send(200, "%s:%s" % (CRUMB_FIELD, CRUMB), ct="text/plain;charset=UTF-8")
        if url.path in ("/", "/api/json"):
            if AUTH_REQUIRED and not authed:
                return self._forbidden()
            return self._send(200, "<html><head><title>Dashboard [Jenkins]</title></head><body>Welcome to Jenkins!</body></html>")
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if url.path != "/createItem":
            return self._send(404, "<html><body>Not Found</body></html>")
        if AUTH_REQUIRED and not self._authenticated():
            return self._forbidden()
        if CSRF_ON and self.headers.get(CRUMB_FIELD) != CRUMB:
            return self._send(403, "<html><body>Error 403 No valid crumb was included in the request</body></html>")
        job = (parse_qs(url.query).get("name") or [""])[0]
        if not job:
            return self._send(400, "<html><body>Query parameter 'name' is required</body></html>")
        ctype = self.headers.get("Content-Type", "")
        if not (ctype.startswith("application/xml") or ctype.startswith("text/xml")):
            return self._send(400, "<html><body>No Content-Type header set</body></html>")

        prog = expando_command(body)
        if prog is None:
            # Not our gadget: a real Jenkins would try to load it as a job config.
            root = re.search(r"<\s*([A-Za-z0-9_.$-]+)", body)
            cause = ("com.thoughtworks.xstream.mapper.CannotResolveClassException: %s"
                     % (root.group(1) if root else "null"))
            return self._send(500, oops(load_trace(job, cause)))
        if not VULN_MODE:
            cause = ("com.thoughtworks.xstream.converters.ConversionException: Refusing to unmarshal "
                     "groovy.util.Expando for security reasons")
            return self._send(500, oops(load_trace(job, cause)))
        if shutil.which(prog):
            # The process starts; Expando.hashCode() then casts the Process to Integer.
            inner = "java.lang.ClassCastException: java.lang.UNIXProcess cannot be cast to java.lang.Integer"
        else:
            inner = 'java.io.IOException: Cannot run program "%s": error=2, No such file or directory' % prog
        cause = ("com.thoughtworks.xstream.converters.ConversionException: %s : %s\n"
                 "---- Debugging information ----\n"
                 "message             : %s\n"
                 "cause-exception     : org.codehaus.groovy.runtime.InvokerInvocationException\n"
                 "cause-message       : %s\n"
                 "class               : java.util.HashMap\n"
                 "required-type       : java.util.HashMap\n"
                 "converter-type      : com.thoughtworks.xstream.converters.collections.MapConverter\n"
                 "path                : /map/entry\n"
                 "-------------------------------\n"
                 "Caused by: org.codehaus.groovy.runtime.InvokerInvocationException: %s\n"
                 "Caused by: %s" % (inner, inner, inner, inner, inner, inner))
        self._send(500, oops(load_trace(job, cause)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
