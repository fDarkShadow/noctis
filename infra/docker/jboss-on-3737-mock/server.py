#!/usr/bin/env python3
# Mock for CVE-2016-3737 — Red Hat JBoss Operations Network (JON) server whose JBoss
# Remoting servlet invoker (/jboss-remoting-servlet-invoker/ServerInvokerServlet/)
# deserializes the POST body with Apache Commons Collections on the classpath, without
# authentication.
#
# The servlet reads one object from a binary body with ObjectInputStream and casts it to
# the invocation request type; any runtime exception escapes to the container, whose 500
# error page shows the exception message (quotes escaped as &#39;). Only the classpath
# differs between the modes:
#
#   vuln    — commons-collections <= 3.2.1: the InvokerTransformer inside the gadget runs
#             while the HashSet is deserialized. The mock reproduces it for the benign
#             no-argument call the noctis feed sends: it extracts the method name from the
#             serialized InvokerTransformer and, when String has no such public method,
#             answers with the FunctorException a real JVM throws:
#               InvokerTransformer: The method '<name>' on 'class java.lang.String' does not exist
#   patched — commons-collections 3.2.2: deserializing InvokerTransformer is refused with
#             UnsupportedOperationException, so the method name is never looked up.
#
# JBOSS_ON3737_FORMAT=text answers with the plain stack trace (unescaped quotes) instead
# of the HTML error page.
# Both messages are what gen/ServerInvokerServlet.java prints on a real Tomcat 9 / JDK 8
# with commons-collections 3.1 / 3.2.2 for the same gadget (stack frames trimmed).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("JBOSS_ON3737_MODE", "patched") == "vuln"
TEXT_FORMAT = os.environ.get("JBOSS_ON3737_FORMAT", "html") == "text"

SERVLET_PREFIX = "/jboss-remoting-servlet-invoker/ServerInvokerServlet"
SER_MAGIC = b"\xac\xed\x00\x05"
INVOKER_TRANSFORMER = b"org.apache.commons.collections.functors.InvokerTransformer"
OBJECT_ARRAY = b"[Ljava.lang.Object;"
STRING_METHODS = {b"toString", b"length", b"hashCode", b"isEmpty", b"trim", b"intern",
                  b"toLowerCase", b"toUpperCase", b"getBytes", b"toCharArray", b"getClass"}

PATCHED_MSG = (
    "Serialization support for org.apache.commons.collections.functors.InvokerTransformer "
    "is disabled for security reasons. To enable it set system property "
    "'org.apache.commons.collections.enableUnsafeSerialization' to 'true', but you must "
    "ensure that your application does not de-serialize objects from untrusted sources."
)
PATCHED_EXC = "java.lang.UnsupportedOperationException"
PATCHED_TRACE = (
    "\torg.apache.commons.collections.functors.FunctorUtils.checkUnsafeSerialization(FunctorUtils.java:183)\n"
    "\torg.apache.commons.collections.functors.InvokerTransformer.readObject(InvokerTransformer.java:149)\n"
)

VULN_EXC = "org.apache.commons.collections.FunctorException"
VULN_TRACE = (
    "\torg.apache.commons.collections.functors.InvokerTransformer.transform(InvokerTransformer.java:128)\n"
    "\torg.apache.commons.collections.map.LazyMap.get(LazyMap.java:151)\n"
    "\torg.apache.commons.collections.keyvalue.TiedMapEntry.getValue(TiedMapEntry.java:73)\n"
    "\torg.apache.commons.collections.keyvalue.TiedMapEntry.hashCode(TiedMapEntry.java:120)\n"
    "\tjava.util.HashMap.hash(HashMap.java:340)\n"
    "\tjava.util.HashSet.readObject(HashSet.java:343)\n"
)

HOME_PAGE = (
    "<html><head><title>JBoss ON</title></head>"
    "<body><h1>JBoss Operations Network</h1><p>Login</p></body></html>"
)


def _invoker_method(body):
    """Method name of the serialized InvokerTransformer when it takes no argument, or None.

    InvokerTransformer's object fields serialize in name order: iArgs (Object[]),
    iMethodName (String), iParamTypes (Class[]). An empty Object[] is `x p <u32 0>`,
    followed by the method name TC_STRING."""
    if not body.startswith(SER_MAGIC) or INVOKER_TRANSFORMER not in body:
        return None
    a = body.find(OBJECT_ARRAY)
    if a < 0:
        return None
    k = body.find(b"\x78\x70\x00\x00\x00\x00\x74", a)
    if k < 0:
        return None
    n = int.from_bytes(body[k + 7:k + 9], "big")
    name = body[k + 9:k + 9 + n]
    return name if len(name) == n else None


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

    def _exception(self, exc, msg, trace):
        if TEXT_FORMAT:
            self._send(500, "%s: %s\n%s" % (exc, msg, trace))
            return

        def esc(s):
            return html.escape(s, quote=True).replace("&#x27;", "&#39;")

        page = (
            "<!doctype html><html lang=\"en\"><head><title>HTTP Status 500 - Internal Server "
            "Error</title></head><body><h1>HTTP Status 500 - Internal Server Error</h1>"
            "<p><b>Type</b> Exception Report</p><p><b>Message</b> %s</p>"
            "<p><b>Exception</b></p><pre>%s: %s\n%s</pre></body></html>"
            % (esc(msg), exc, esc(msg), esc(trace))
        )
        self._send(500, page, ct="text/html;charset=utf-8")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, HOME_PAGE, ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if not path.startswith(SERVLET_PREFIX):
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
            return
        if not body.startswith(SER_MAGIC):
            self._exception("java.io.StreamCorruptedException", "invalid stream header", "")
            return
        if INVOKER_TRANSFORMER not in body:
            self._send(204, b"")
            return
        if not VULN_MODE:
            self._exception(PATCHED_EXC, PATCHED_MSG, PATCHED_TRACE)
            return
        name = _invoker_method(body)
        if name is None or name in STRING_METHODS:
            self._send(204, b"")
            return
        msg = ("InvokerTransformer: The method '%s' on 'class java.lang.String' does not exist"
               % name.decode("latin-1"))
        self._exception(VULN_EXC, msg, VULN_TRACE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
