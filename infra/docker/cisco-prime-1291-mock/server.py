#!/usr/bin/env python3
# Mock for CVE-2016-1291 — Cisco Prime Infrastructure XMP data handler servlet
# (/xmp_data_handler_service/xmpDataOperationRequestServlet) deserializing the POST body
# with Apache Commons Collections on the classpath, without authentication.
#
# The servlet reads a UTF string and then an object from the body with ObjectInputStream
# and writes the exception text back in a 200 reply when deserialization fails. Only the
# classpath differs between the modes:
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
# CISCO_PI1291_FORMAT=html wraps the exception in an HTML error page with the quotes
# escaped (&#39;), as an application server error page may render it.
# Both reply texts are what gen/Sink.java prints on a real JDK with commons-collections
# 3.2.1 / 3.2.2 for the same gadget (stack frames trimmed).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("CISCO_PI1291_MODE", "patched") == "vuln"
HTML_FORMAT = os.environ.get("CISCO_PI1291_FORMAT", "text") == "html"

SERVLET = "/xmp_data_handler_service/xmpDataOperationRequestServlet"
SER_MAGIC = b"\xac\xed\x00\x05"
UTF_BLOCK = b"\x77"  # TC_BLOCKDATA holding the writeUTF() string the servlet reads first
INVOKER_TRANSFORMER = b"org.apache.commons.collections.functors.InvokerTransformer"
OBJECT_ARRAY = b"[Ljava.lang.Object;"
STRING_METHODS = {b"toString", b"length", b"hashCode", b"isEmpty", b"trim", b"intern",
                  b"toLowerCase", b"toUpperCase", b"getBytes", b"toCharArray", b"getClass"}

PATCHED_EXC = (
    "java.lang.UnsupportedOperationException: Serialization support for "
    "org.apache.commons.collections.functors.InvokerTransformer is disabled for security "
    "reasons. To enable it set system property "
    "'org.apache.commons.collections.enableUnsafeSerialization' to 'true', but you must "
    "ensure that your application does not de-serialize objects from untrusted sources.\n"
    "\tat org.apache.commons.collections.functors.FunctorUtils.checkUnsafeSerialization(FunctorUtils.java:183)\n"
    "\tat org.apache.commons.collections.functors.InvokerTransformer.readObject(InvokerTransformer.java:149)\n"
)

HOME_PAGE = (
    "<html><head><title>Cisco Prime Infrastructure</title></head>"
    "<body><h1>Cisco Prime Infrastructure</h1><p>Login</p></body></html>"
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


def _vuln_exc(name):
    return (
        "org.apache.commons.collections.FunctorException: InvokerTransformer: The method '%s' "
        "on 'class java.lang.String' does not exist\n"
        "\tat org.apache.commons.collections.functors.InvokerTransformer.transform(InvokerTransformer.java:129)\n"
        "\tat org.apache.commons.collections.map.LazyMap.get(LazyMap.java:151)\n"
        "\tat org.apache.commons.collections.keyvalue.TiedMapEntry.getValue(TiedMapEntry.java:73)\n"
        "\tat java.util.HashSet.readObject(HashSet.java:342)\n"
        % name.decode("latin-1")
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

    def _exception(self, text):
        if HTML_FORMAT:
            page = ("<html><head><title>Error</title></head><body><h1>Error</h1><pre>%s</pre>"
                    "</body></html>" % html.escape(text, quote=True).replace("&#x27;", "&#39;"))
            self._send(200, page, ct="text/html")
        else:
            self._send(200, text)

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
        if path != SERVLET:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
            return
        if not body.startswith(SER_MAGIC + UTF_BLOCK):
            self._exception("java.io.StreamCorruptedException: invalid stream header\n")
            return
        if INVOKER_TRANSFORMER not in body:
            self._send(200, "OK")
            return
        if not VULN_MODE:
            self._exception(PATCHED_EXC)
            return
        name = _invoker_method(body)
        if name is None or name in STRING_METHODS:
            self._send(200, "OK")
            return
        self._exception(_vuln_exc(name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
