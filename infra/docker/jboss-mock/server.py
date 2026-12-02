#!/usr/bin/env python3
# Mock for CVE-2017-12149 (JBoss HTTPInvoker ReadOnlyAccessFilter deserialization RCE).
#
# Vuln mode simulates an unsecured JBoss AS whose ReadOnlyAccessFilter feeds the body of
# a POST to /invoker/readonly straight into ObjectInputStream.readObject():
#
#   * POST /invoker/readonly — the real-exploitation path. The mock inspects the body:
#     only if it is a genuine Java serialized object (serialization magic ac ed 00 05)
#     AND carries an embedded http:// URL does it "deserialize" it, which for the
#     noctis URLDNS-style gadget means performing the outbound lookup the reconstructed
#     java.net.URL triggers — i.e. a single benign HTTP GET to that URL (the OOB
#     beacon). A plain fingerprint POST that is not a real serialized object does NOT
#     beacon, so only a true deserialization payload is confirmed.
#   * GET /invoker/readonly (and JMXInvokerServlet) — the inert exposure signature:
#     answers unauthenticated with Content-Type application/x-java-serialized-object.
#
# Patched mode simulates a server with the invoker war undeployed / ReadOnlyAccessFilter
# removed: the invoker endpoints return 404 (GET) or 403 (POST) and NEVER beacon.
#
# Also mocks jboss/jboss-console-auth-bypass (CVE-2010-0738 / CVE-2010-1428 /
# CVE-2010-1429 / CVE-2008-3273):
#
#   * Vuln mode: /jmx-console/* and /web-console/* sit behind a security-constraint that
#     only lists GET and POST — those verbs get 401, every other verb (PUT, HEAD) reaches
#     the page unauthenticated. checkJNDI.jsp / ServerInfo.jsp render their pages,
#     HtmlAdaptor answers, unknown console paths give 404. /status lists the deployed
#     web contexts without authentication.
#   * Vuln mode with JBOSS_CONSOLE_MODE=head_only: a jmx-console without checkJNDI.jsp
#     (404), a web-console without ServerInfo.jsp (GET still 401, other verbs 404) and no status
#     servlet (404) — only the HEAD-on-HtmlAdaptor bypass
#     remains, exercising the feed's fallback branch.
#   * Patched mode: the constraint covers every verb — 401 for all methods on the
#     consoles and on /status.
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JBOSS_MODE", "patched") == "vuln"
HEAD_ONLY = os.environ.get("JBOSS_CONSOLE_MODE", "full") == "head_only"

CONSOLE_PREFIXES = ("/jmx-console", "/web-console")

UNAUTH_PAGE = (
    "<html><head><title>JBoss Web - Error report</title></head><body>"
    "<h1>HTTP Status 401 - </h1><p>This request requires HTTP authentication ().</p>"
    "</body></html>"
)

CHECK_JNDI_PAGE = (
    "<html><head><title>JNDI Check</title></head><body>"
    "<h1>JNDI Checking for host 127.0.0.1</h1>"
    "<p>InitialContext: OK, java:comp/env lookup OK</p></body></html>"
)

WEB_SERVERINFO_PAGE = (
    "<html><head><title>JBoss Management Console - Server Information</title></head>"
    "<body><h2>Server Info</h2><p>JBoss Application Server</p>"
    "<p>Version: 4.2.3.GA</p></body></html>"
)

HTMLADAPTOR_PAGE = (
    "<html><head><title>MBean Inspector</title></head><body>"
    "<h2>MBean Name: jboss.system:type=ServerInfo</h2></body></html>"
)

STATUS_PAGE = (
    "<html><head><title>Tomcat Status</title></head><body>"
    "<h1>JVM</h1><p>Free memory: 120 MB Total memory: 256 MB</p>"
    "<h1>Application list</h1><p>localhost/jmx-console localhost/web-console "
    "localhost/invoker</p></body></html>"
)

INVOKER_PATHS = ("/invoker/readonly", "/invoker/JMXInvokerServlet")

# Java serialization stream header (ObjectOutputStream): STREAM_MAGIC + STREAM_VERSION.
SER_MAGIC = b"\xac\xed\x00\x05"

# Inert placeholder standing in for the JBoss MarshalledInvocation response on a GET.
# Plain text, NOT a real serialized object.
INVOKER_STREAM = "NOCTIS_JBOSS_CONFIRMED jboss-http-invoker MarshalledInvocation (inert placeholder)"

HOME_PAGE = (
    "<html><head><title>Welcome to JBoss AS</title></head>"
    "<body><h1>Welcome to JBoss</h1><p>JBoss Application Server</p></body></html>"
)


def _extract_url(body):
    """Pull the attacker-controlled URL out of the serialized java.net.URL gadget the
    way a real deserializer would: the URL is a length-prefixed TC_STRING (0x74 + u16
    length + UTF-8 bytes), so we locate the "http://" value string and slice exactly the
    declared number of bytes — never over-reading into the trailing stream markers."""
    i = body.find(b"http://")
    if i < 2:
        return None
    length = int.from_bytes(body[i - 2:i], "big")
    if length < 7 or i + length > len(body):
        return None
    return body[i:i + length].decode("latin-1")


def _deserialize_lookup(body):
    """Simulate the target deserializing the URLDNS gadget: if the body is a real Java
    serialized object embedding an http:// URL, perform the single outbound lookup that
    reconstructing the java.net.URL key triggers. Returns True if a beacon was sent."""
    if not body.startswith(SER_MAGIC):
        return False
    target = _extract_url(body)
    if not target:
        return False
    try:
        urllib.request.urlopen(target, timeout=5)
    except Exception:
        pass
    return True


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

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def _console(self, method):
        """Console / status routing. Returns True when the request was handled."""
        path = self._path()
        in_console = any(path == p or path.startswith(p + "/") for p in CONSOLE_PREFIXES)
        if not in_console and path != "/status":
            return False
        body_out = method != "HEAD"
        if not VULN_MODE:
            # Patched: the constraint covers every verb.
            self._reply(401, UNAUTH_PAGE, body_out, auth=True)
            return True
        if path == "/status":
            if HEAD_ONLY:
                self._reply(404, "<html><body>Not Found</body></html>", body_out)
            elif method == "GET":
                self._reply(200, STATUS_PAGE, body_out)
            else:
                self._reply(405, "<html><body>Method Not Allowed</body></html>", body_out)
            return True
        if method in ("GET", "POST"):
            # The only verbs the vulnerable security-constraint lists.
            self._reply(401, UNAUTH_PAGE, body_out, auth=True)
            return True
        # Any other verb bypasses the constraint.
        if path == "/jmx-console/checkJNDI.jsp" and not HEAD_ONLY:
            self._reply(200, CHECK_JNDI_PAGE, body_out)
        elif path == "/web-console/ServerInfo.jsp" and not HEAD_ONLY:
            self._reply(200, WEB_SERVERINFO_PAGE, body_out)
        elif path == "/jmx-console/HtmlAdaptor" and method == "HEAD":
            # HtmlAdaptor only implements doGet/doPost; HEAD maps to doGet.
            self._reply(200, HTMLADAPTOR_PAGE, body_out)
        elif path == "/jmx-console/HtmlAdaptor":
            self._reply(405, "<html><body>Method Not Allowed</body></html>", body_out)
        else:
            self._reply(404, "<html><body>Not Found</body></html>", body_out)
        return True

    def _reply(self, code, body, body_out, auth=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if auth:
            self.send_header("WWW-Authenticate", 'Basic realm="JBoss JMX Console"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body_out:
            self.wfile.write(body)

    def _drain(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)

    def do_HEAD(self):
        if not self._console("HEAD"):
            self._reply(404, "<html><body>Not Found</body></html>", False)

    def do_PUT(self):
        self._drain()
        if not self._console("PUT"):
            self._reply(404, "<html><body>Not Found</body></html>", True)

    def do_GET(self):
        if self._console("GET"):
            return
        path = self._path()
        if path in INVOKER_PATHS:
            if VULN_MODE:
                # Unsecured invoker: reachable unauthenticated, answers with the
                # invocation-stream content type (inert exposure signature).
                self._send(200, INVOKER_STREAM, ct="application/x-java-serialized-object")
            else:
                # Patched: invoker undeployed / filtered.
                self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
        elif path == "/":
            self._send(200, HOME_PAGE, ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path = self._path()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if self._console("POST"):
            return
        if path in INVOKER_PATHS:
            if VULN_MODE:
                # ReadOnlyAccessFilter feeds the body to readObject(): deserializing the
                # URLDNS gadget triggers the embedded outbound lookup (the OOB beacon).
                self._deserialize_lookup(body)
                self._send(200, INVOKER_STREAM, ct="application/x-java-serialized-object")
            else:
                # Patched: the invoker rejects unauthenticated POSTs and never beacons.
                self._send(403, "<html><body>Forbidden</body></html>", ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def _deserialize_lookup(self, body):
        return _deserialize_lookup(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
