#!/usr/bin/env python3
# Mock for CVE-2016-5229 — Atlassian Bamboo remote-agent message resource
# (/agentServer/message) deserializing the POST body with Apache Commons Collections on
# the classpath. The caller needs an agent fingerprint, handed out by
# /agentServer/GetFingerprint.action?agent=elastic.
#
#   vuln    — commons-collections <= 3.2.1: the InvokerTransformer inside the gadget runs
#             while the HashSet is deserialized. For the benign no-argument call the noctis
#             feed sends, the mock extracts the method name from the serialized
#             InvokerTransformer and answers 500 with the FunctorException a real JVM throws:
#               InvokerTransformer: The method '<name>' on 'class java.lang.String' does not exist
#   patched — fixed Bamboo: the fingerprint endpoint and the message resource refuse
#             (403), so nothing is deserialized.
# BAMBOO5229_MODE=cc322 serves the vulnerable Bamboo with commons-collections 3.2.2:
# UnsupportedOperationException, no marker. BAMBOO5229_FORMAT=html wraps the exception
# in an HTML error page with the quotes escaped (&#39;).
# Both exception texts are what gen/Sink.java prints on a real JDK for the same gadget.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BAMBOO5229_MODE", "patched")
HTML_FORMAT = os.environ.get("BAMBOO5229_FORMAT", "text") == "html"
FINGERPRINT = "c7f1a5d0-3b1e-4a0e-9d52-5e6f2a1b8c33"

SER_MAGIC = b"\xac\xed\x00\x05"
INVOKER_TRANSFORMER = b"org.apache.commons.collections.functors.InvokerTransformer"
OBJECT_ARRAY = b"[Ljava.lang.Object;"
STRING_METHODS = {b"toString", b"length", b"hashCode", b"isEmpty", b"trim", b"intern",
                  b"toLowerCase", b"toUpperCase", b"getBytes", b"toCharArray", b"getClass"}

CC322_EXC = (
    "java.lang.UnsupportedOperationException: Serialization support for "
    "org.apache.commons.collections.functors.InvokerTransformer is disabled for security "
    "reasons. To enable it set system property "
    "'org.apache.commons.collections.enableUnsafeSerialization' to 'true', but you must "
    "ensure that your application does not de-serialize objects from untrusted sources.\n"
    "\tat org.apache.commons.collections.functors.FunctorUtils.checkUnsafeSerialization(FunctorUtils.java:183)\n"
)


def _invoker_method(body):
    """Method name of the serialized InvokerTransformer when it takes no argument, or None."""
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
            self._send(500, page, ct="text/html")
        else:
            self._send(500, text)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/agentServer/GetFingerprint.action" and MODE != "patched":
            self._send(200, "agent=%s&fingerprint=%s&version=5.11.3" % ("elastic", FINGERPRINT))
        elif path == "/agentServer/GetFingerprint.action":
            self._send(403, "<html><body>Forbidden</body></html>", ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path != "/agentServer/message" or MODE == "patched":
            self._send(404 if path != "/agentServer/message" else 403,
                       "<html><body>Not Found</body></html>", ct="text/html")
            return
        if "fingerprint=" + FINGERPRINT not in query:
            self._send(401, "Invalid fingerprint")
            return
        if not body.startswith(SER_MAGIC):
            self._exception("java.io.StreamCorruptedException: invalid stream header\n")
            return
        if INVOKER_TRANSFORMER not in body:
            self._send(200, "OK")
            return
        if MODE == "cc322":
            self._exception(CC322_EXC)
            return
        name = _invoker_method(body)
        if name is None or name in STRING_METHODS:
            self._send(200, "OK")
            return
        self._exception(_vuln_exc(name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
