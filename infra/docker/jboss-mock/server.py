#!/usr/bin/env python3
# Mock for CVE-2017-12149 (JBoss HTTPInvoker ReadOnlyAccessFilter deserialization RCE).
#
# Vuln mode simulates an unsecured JBoss AS whose ReadOnlyAccessFilter (mapped on
# /invoker/readonly/*) feeds the request body straight into ObjectInputStream.readObject().
# Replies follow the real filter (JBoss AS 6.1.0 invoker.war, checked on Tomcat 9 with the
# shipped ReadOnlyAccessFilter.class) rendered as a JBoss Web error report:
#
#   * GET /invoker/readonly — empty body: new ObjectInputStream() throws EOFException,
#     500 error report whose stack trace names ReadOnlyAccessFilter.doFilter.
#   * POST /invoker/readonly — the mock parses the first object of a Java serialization
#     stream (ac ed 00 05, TC_OBJECT, TC_CLASSDESC, name) like readObject() would: a class
#     the server does not have gives ServletException("Failed to read MarshalledInvocation")
#     with root cause java.lang.ClassNotFoundException: <that class name>. A body that is
#     not a serialization stream gives StreamCorruptedException / EOFException.
#   * JBOSS_INVOKER_MODE=no_root_cause — same GET page, but the POST error report omits the
#     root cause (a front end that trims error pages): only the exposure branch can fire.
#
# Patched mode simulates a server with the invoker war undeployed / ReadOnlyAccessFilter
# removed: the invoker endpoints return 404 (GET) or 403 (POST).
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
#
# Also mocks jboss/CVE-2007-1036 (consoles deployed without any security-constraint),
# selected with JBOSS_MODE=vuln plus JBOSS_CONSOLE_MODE=
#   * open        — JBoss AS 4.x layout: GET /jmx-console/ forwards to the JMX Agent View
#                   (MBean list with inspectMBean&name= links), HtmlAdaptor?action=
#                   displayMBeans renders the same view, /web-console/ServerInfo.jsp
#                   renders the server information page with its Version: field.
#   * open6       — JBoss AS 6.x layout: /jmx-console/ is a frameset titled
#                   "JBoss JMX Management Console - <host>", the Agent View writes
#                   inspectMBean&amp;name= links, no web-console (404).
#   * index_only  — only the jmx-console landing page answers (Agent View 404, no
#                   web-console): exercises the feed's QoD 70 fallback.
#   Real paths and markers follow the JSPs shipped in JBoss AS 4.0.5.GA / 6.1.0.Final.
#   /jmx-console without a trailing slash answers 302 to /jmx-console/, as Tomcat does.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JBOSS_MODE", "patched") == "vuln"
CONSOLE_MODE = os.environ.get("JBOSS_CONSOLE_MODE", "full")
HEAD_ONLY = CONSOLE_MODE == "head_only"
OPEN_MODES = ("open", "open6", "index_only")

INVOKER_MODE = os.environ.get("JBOSS_INVOKER_MODE", "full")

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

INVOKER_PATHS = ("/invoker/JMXInvokerServlet",)


READONLY_PATH = "/invoker/readonly"
KNOWN_CLASSES = ("org.jboss.invocation.MarshalledInvocation",)


def _error_report(exception, root_cause=None):
    """JBoss Web 3 (JBoss AS 6) ErrorReportValve page for an uncaught exception."""
    page = (
        "<html><head><title>JBoss Web/3.0.0-CR2 - Error report</title></head><body>"
        "<h1>HTTP Status 500 - </h1><HR size=\"1\" noshade=\"noshade\">"
        "<p><b>type</b> Exception report</p><p><b>message</b> <u></u></p>"
        "<p><b>description</b> <u>The server encountered an internal error () that "
        "prevented it from fulfilling this request.</u></p>"
        "<p><b>exception</b> <pre>" + exception + "</pre></p>"
    )
    if root_cause:
        page += "<p><b>root cause</b> <pre>" + root_cause + "</pre></p>"
    page += ("<p><b>note</b> <u>The full stack trace of the root cause is available in "
             "the JBoss Web/3.0.0-CR2 logs.</u></p><HR size=\"1\" noshade=\"noshade\">"
             "<h3>JBoss Web/3.0.0-CR2</h3></body></html>")
    return page


FILTER_FRAME = ("\torg.jboss.invocation.http.servlet.ReadOnlyAccessFilter.doFilter("
                "ReadOnlyAccessFilter.java:%d)\n"
                "\torg.jboss.web.tomcat.security.SecurityAssociationValve.invoke("
                "SecurityAssociationValve.java:183)\n")

EOF_TRACE = (
    "java.io.EOFException\n"
    "\tjava.io.ObjectInputStream$PeekInputStream.readFully(ObjectInputStream.java:2281)\n"
    "\tjava.io.ObjectInputStream$BlockDataInputStream.readShort(ObjectInputStream.java:2750)\n"
    "\tjava.io.ObjectInputStream.readStreamHeader(ObjectInputStream.java:780)\n"
    "\tjava.io.ObjectInputStream.&lt;init&gt;(ObjectInputStream.java:280)\n"
    + FILTER_FRAME % 102
)


def _readonly_reply(body):
    """What ReadOnlyAccessFilter.doFilter() turns a request body into (status, page)."""
    if len(body) < 4:
        return 500, _error_report(EOF_TRACE)
    if body[:4] != b"\xac\xed\x00\x05":
        trace = ("java.io.StreamCorruptedException: invalid stream header: %s\n"
                 "\tjava.io.ObjectInputStream.readStreamHeader(ObjectInputStream.java:783)\n"
                 % body[:4].hex().upper()) + FILTER_FRAME % 102
        return 500, _error_report(trace)
    # TC_OBJECT (0x73) + TC_CLASSDESC (0x72) + u16 length + class name
    name = None
    if len(body) >= 8 and body[4] == 0x73 and body[5] == 0x72:
        n = int.from_bytes(body[6:8], "big")
        if len(body) >= 8 + n:
            name = body[8:8 + n].decode("utf-8", "replace")
    if name is None or name in KNOWN_CLASSES:
        # Not modelled: a real MarshalledInvocation / other stream shape.
        return 500, _error_report("java.io.EOFException\n" + FILTER_FRAME % 106)
    exc = ("javax.servlet.ServletException: Failed to read MarshalledInvocation\n"
           + FILTER_FRAME % 110)
    if INVOKER_MODE == "no_root_cause":
        return 500, _error_report(exc)
    cause = ("java.lang.ClassNotFoundException: %s from BaseClassLoader@6a3b8d41"
             "{VFSClassLoaderPolicy@1f2a3c4b{name=vfs:///opt/jboss/server/default/deploy/"
             "http-invoker.sar domain=ClassLoaderDomain@4d5e6f70{name=DefaultDomain}}}\n"
             "\torg.jboss.classloader.spi.base.BaseClassLoader.loadClass("
             "BaseClassLoader.java:480)\n"
             "\tjava.lang.Class.forName0(Native Method)\n"
             "\tjava.io.ObjectInputStream.resolveClass(ObjectInputStream.java:603)\n"
             "\tjava.io.ObjectInputStream.readObject(ObjectInputStream.java:351)\n"
             % name.replace("&", "&amp;").replace("<", "&lt;")) + FILTER_FRAME % 106
    return 500, _error_report(exc, cause)


# Inert placeholder standing in for the JBoss MarshalledInvocation response on a GET.
# Plain text, NOT a real serialized object.
INVOKER_STREAM = "NOCTIS_JBOSS_CONFIRMED jboss-http-invoker MarshalledInvocation (inert placeholder)"

AGENT_VIEW_4 = (
    "<html>\n<head>\n   <title>JBoss JMX Management Console</title>\n"
    "   <link rel=\"stylesheet\" href=\"style_master.css\" type=\"text/css\">\n</head>\n"
    "<body>\n<h1>JMX Agent View <code>jboss-host</code></h1>\n<hr>\n"
    "<h2 class='DomainName'>jboss.system</h2>\n<ul class='MBeanList'>\n"
    "   <li><a href=\"HtmlAdaptor?action=inspectMBean&name=jboss.system%3Atype%3DServerInfo\">"
    "type=ServerInfo</a></li>\n"
    "   <li><a href=\"HtmlAdaptor?action=inspectMBean&name=jboss.system%3Aservice%3DMainDeployer\">"
    "service=MainDeployer</a></li>\n</ul>\n</body>\n</html>\n"
)

INDEX_6 = (
    "<?xml version=\"1.0\"?>\n<html>\n<head>\n"
    "<title>JBoss JMX Management Console - jboss-host (0.0.0.0)</title>\n</head>\n"
    "<frameset  cols=\"255,*\">\n"
    "    <frame name=\"ObjectFilterView\" src=\"filterView.jsp\">\n"
    "    <frame name=\"ObjectNodeView\"   src=\"HtmlAdaptor?action=displayMBeans\">\n"
    "</frameset>\n</html>\n"
)

AGENT_VIEW_6 = (
    "<html>\n<head>\n   <title>JBoss JMX Management Console - jboss-host (0.0.0.0)</title>\n"
    "</head>\n<body>\n<table><tr><td height=\"105\" align=\"center\"><h1>JMX Agent View</h1>"
    "<h3>jboss-host (0.0.0.0) - default</h3></td></tr></table>\n"
    "   <h2><a href=\"javascript:document.applyFilter.filter.value='jboss.system:*';"
    "document.applyFilter.submit()\">jboss.system</a></h2>\n"
    "     <li><a href=\"HtmlAdaptor?action=inspectMBean&amp;name=jboss.system%3Atype%3DServerInfo\">"
    "type=ServerInfo</a></li>\n</body>\n</html>\n"
)

WEB_SERVERINFO_OPEN = (
    "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n"
    "<title>JBoss Management Console - Server Information</title>\n</head>\n<body>\n"
    "<h3>JBoss&trade; Application Server</h3>\n<h4>Version</h4>\n"
    "<p align=\"left\"><font size=\"1\"><b>Version: </b>4.0.5.GA (build: CVSTag=Branch_4_0 "
    "date=200610162339)</font></p>\n"
    "<p align=\"left\"><font size=\"1\"><b>Version Name: </b>Zion</font></p>\n"
    "<div id=\"credits\">JBoss&trade; Management Console</div>\n</body>\n</html>\n"
)

NOT_FOUND = "<html><body>Not Found</body></html>"

HOME_PAGE = (
    "<html><head><title>Welcome to JBoss AS</title></head>"
    "<body><h1>Welcome to JBoss</h1><p>JBoss Application Server</p></body></html>"
)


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
        if VULN_MODE and CONSOLE_MODE in OPEN_MODES:
            self._open_console(method, path, body_out)
            return True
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

    def _open_console(self, method, path, body_out):
        """CVE-2007-1036: consoles without any security-constraint."""
        raw = self.path.split("?", 1)[0]
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        if method not in ("GET", "POST"):
            self._reply(405, "<html><body>Method Not Allowed</body></html>", body_out)
        elif raw == "/jmx-console":
            self.send_response(302)
            self.send_header("Location", "/jmx-console/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif raw == "/jmx-console/":
            self._reply(200, INDEX_6 if CONSOLE_MODE != "open" else AGENT_VIEW_4, body_out)
        elif path == "/jmx-console/HtmlAdaptor" and query == "action=displayMBeans" \
                and CONSOLE_MODE != "index_only":
            self._reply(200, AGENT_VIEW_6 if CONSOLE_MODE == "open6" else AGENT_VIEW_4, body_out)
        elif path == "/web-console/ServerInfo.jsp" and CONSOLE_MODE == "open":
            self._reply(200, WEB_SERVERINFO_OPEN, body_out)
        else:
            self._reply(404, NOT_FOUND, body_out)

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
        if path == READONLY_PATH or path.startswith(READONLY_PATH + "/"):
            if VULN_MODE:
                self._send(*_readonly_reply(b""), ct="text/html;charset=utf-8")
            else:
                self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
        elif path in INVOKER_PATHS:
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
        if path == READONLY_PATH or path.startswith(READONLY_PATH + "/"):
            if VULN_MODE:
                # ReadOnlyAccessFilter feeds the body to readObject().
                self._send(*_readonly_reply(body), ct="text/html;charset=utf-8")
            else:
                # Patched: invoker undeployed / filtered.
                self._send(403, "<html><body>Forbidden</body></html>", ct="text/html")
        elif path in INVOKER_PATHS:
            if VULN_MODE:
                self._send(200, INVOKER_STREAM, ct="application/x-java-serialized-object")
            else:
                # Patched: the invoker rejects unauthenticated POSTs.
                self._send(403, "<html><body>Forbidden</body></html>", ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
