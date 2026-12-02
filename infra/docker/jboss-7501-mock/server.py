#!/usr/bin/env python3
# Mock for CVE-2015-7501 — JBoss HTTP invoker servlets deserializing POST bodies with
# Apache Commons Collections on the classpath.
#
# Both modes expose /invoker/JMXInvokerServlet and /invoker/EJBInvokerServlet
# unauthenticated, as a real JBoss AS 4/5/6 does: the servlet readObject()s the POST
# body and, when that throws, serializes the exception back in the response
# (Content-Type application/x-java-serialized-object). Only the classpath differs:
#
#   vuln    — commons-collections 3.1: an InvokerTransformer chain is executed while
#             the HashSet is deserialized. The mock reproduces that for the benign
#             `Class.forName(<arg>)` call the noctis feed sends: it extracts the
#             InvokerTransformer method name + argument from the serialized gadget and,
#             for forName on a class that does not exist, answers with the
#             FunctorException -> InvocationTargetException -> ClassNotFoundException(<arg>)
#             a real JVM produces. Any other method is never "run".
#   patched — commons-collections 3.2.2: deserializing InvokerTransformer is refused
#             with UnsupportedOperationException ("Serialization support ... is
#             disabled"), so the argument never reaches Class.forName and is never echoed.
#
# The two exception bodies are the exact bytes ObjectOutputStream produced on a real JDK
# for the noctis gadget against commons-collections 3.1 / 3.2.2 (see gen/ for the
# generator and the offline InvokerServlet stand-in). Like the real servlet, the mock
# wraps them in an Externalizable MarshalledValue, so they travel in block-data mode
# (a TC_BLOCKDATALONG header every 1024 bytes), and sends the body with chunked
# transfer-encoding: the feed must match across both kinds of framing.
import base64
import os
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("JBOSS7501_MODE", "patched") == "vuln"

INVOKER_PATHS = ("/invoker/JMXInvokerServlet", "/invoker/EJBInvokerServlet")
SER_CT = "application/x-java-serialized-object; class=org.jboss.invocation.MarshalledValue"
SER_MAGIC = b"\xac\xed\x00\x05"
INVOKER_TRANSFORMER = b"org.apache.commons.collections.functors.InvokerTransformer"
OBJECT_ARRAY = b"[Ljava.lang.Object;"

# Placeholder class name the vuln template was generated with (TC_STRING, 43 bytes).
PLACEHOLDER = b"\x74\x00\x2b" + b"Noctis_" + b"X" * 36

# Serialized FunctorException(... ClassNotFoundException(PLACEHOLDER)) — CC 3.1.
VULN_EXC = zlib.decompress(base64.b64decode(
    "eNrtVk1MHVUUvjx+yk/LT4HSAimvlYBSHcBSLX3YhD6gJXnQBAgxsmguMxfewPxx5w48SNRodWdqXJm46LYbNyYuunCpbpom"
    "LtSdLkzc6cZ9xXPuzJuZxww8TYyJSd/ivDtnznzn3HPPd879/HdS73IyavNNhTpULTJFtU3Ttlz4NwymCh3Xc56lCpvPllTm"
    "oKa25f6lj/u0JxlSUyBN3LZFnnouE6S7sEV36ahBrc3RlSK39+i6wXIlTnpRr6BeWfIsoZssBHt4r+F288T9XzOEgGFnZBha"
    "fPds4GZvrv/rhEXo4odvrw1P7j1+UkvqCqRexWB2yDsY3RmNCaobC8x16SZEeDYW4bLgurWZWyPNrqDq9gqnKlhcXKswKb+Y"
    "NZjJLJErkC7XcxwOgEwLQ3QFafc/84RujBZ0V+RKDsbQKMjqvLVrbzMOOJa7YXOT8RvZlSLLmkwUbS07DLpFarLhrG1lh1WD"
    "um422mQen4ezosjZXpZaWVb26fFyrL5hMtbM3MjU1LPLk5g4hxByFs6674QPaNM3nw299tOHGdJ4izRgpFTMk2ZDt9iiZ64z"
    "XiBtMryCTTUmY8Yt1hdIq8bgBaZThhtoGzd0g8Wsmv0NV2hszauwOeNrVhl3YY9SWXJqIPgPBKmljiPIjSrVuuFXq6sk0y5I"
    "T1KpYEYEaRJllePIDZxGrwe4av0HTvNFCunSKp0mldIpYnfEvX0aeBup4s2kjlKgB/sLFPJxOlgF+6iFMo9jzgeYE1Uwt9n+"
    "LjU8pqzoTAO4WUvwfUE64o+Bi0ZwsYq2cT8l6QdFL4o+MCtSt5i3tdAM6rBmCSLukDWITFHugIm/i2AVuKjDb+FQpOU6xebS"
    "9Oq4MqaMX1XGQ7TMluRYFsUl2LrjCVy+gGIw8rme9LnMROATVoHPZs6odnd9CzKSgkI2AWV0S9tWdEswblFD4WwD06fM6Bz+"
    "FmRx36GWZrBpVYUGYcPZDxz/MnDboMuSTHGZmQGX5yPClv35YIK0+IuwlpQUjLpFwLggMXRb8XcHjY9RUzJVkHMJXRBXux/X"
    "0klJafooiT5vwTH4cCF6TBegt2KylxnXqTFDBU3BbvxNHu7rKK5D55anwzXdonz/2IAafqn4qCU60rG0BPfHrFGMpJXPH9WM"
    "sPxPBTQbQ5ptrduQRsyfSpFdSlEIR3EZ3zWg2oIWtOw/CtJZqSgnyOE21skS2/GYW0Hp1pBq0yhuAV1MaDBgwslAVOf5iN2D"
    "s6Yj9nEsHTzu+XLq0cOf5UwowQdXkvU1Hwa+QjlwPRxz178YevDjzqAtB3+DkC/loIW5PBQb8T6OvsvuOoxLoBCCYK7WnnZn"
    "go5R6zge/jeDvisi2ycy5y+jeOW40gZ64FIe7HiqESbr7TBZbSjaE033IDToRNF1TFdGcQ5FD4rzyRYbtT4U/Sf1RhQXK7ti"
    "1MdQXE7b7tYRo6H0XofLF1G8dFxFQyv7N7LrdxdcXkUxgeJaepOoJNBkNbajyFVjN4o3/gtSR0RDkT+JiShmHQl9G8l19B63"
    "aIs527Oii+O7bz3duPl99kEtMirDSj6bUM5DZ72yaAON3Htv/o1fyKILUSbeA4yhipFlyJubcsvTDaFb+egyB7eUpLJ8NcKv"
    "wovd0WL6KjEXAycxIHdw2nEqvHXE34YTbDPtPFvBQfeRRJZh2o9Gm45yeHj4J6C0HUGBmR+feI3BRTxtVNQ8kqdqowCkU4Fp"
    "WkLef967nveu/3nvckp/AYxZjwE="))

# Serialized UnsupportedOperationException from CC 3.2.2's InvokerTransformer.readObject.
PATCHED_EXC = zlib.decompress(base64.b64decode(
    "eNrdVj1sHEUUHl9sY18SEycYO06Ih8jJRRasbQhIiU2kEMfE0tmRbCdNCjS3+8439v5l5q3jcwFFRAPUFBSp+GkokUiLBDQ0"
    "NNBBgYRogII+Eu/tru8nPtsRQghR3Lu3s9/73pv3Mzuf/S56rBGldbWpHF+Fa86t0CZxHBkE72YMRqGOwutbLsSs/PEl/Hr8"
    "/ntvF4TYMmK0abWchKgDaAAfvNn7RvHi/V8y4IkmsIH47tHYldGZ01/tQqzWTHRPVXz4/ptXSpfuPfz2kOguix5XJRZQDJUZ"
    "OcnIyQZypiyOeoBK+4tgrVoj3PEW3AoaHa7N3BFFi8rdWDXKJcSZO22QnRfXfQggRKJ8hhNhiBC8RtQWxbHMLEHtT5a1xZmt"
    "+K54S/Rh12srYLTy9XaaNJnnUVYjIyOz5qhYuTVw3CgIiIj+fR/clNSpJqGLkbHOQrgZbYChSEJLdgEYqa30tOVteimVBTcx"
    "GuvSgLJsLFcjCSEDpEZ6Tb+6RQhkbCKqICFLB7jPrKnyqgpteyhJjGQJTQKlF2QlQVmPEhkkFsmhTQxIrKl00UgVx752s517"
    "EVgZRig9eNHmfCCjyjo5tLJqokBSvxjioT1ZsnbBOonZKUnWB7tLUpifmJ19dPYSt0wshLhAnXtqHwPV//WH51/98Z2C6Htd"
    "9HI6FS6Ioq9DWEqCCpiyeNr1lbXlSHlgllQAXMmeshjwgF5w11zj9/lqX1X70IIqBoC1yGtbibykDXM0W7kNxlJm0sWtuIuC"
    "/wLFIcoZiotP2hvzmXKLGo/acLD10eEsoBghDnejQx3jON3DEXb8EWsDKC7//Z5EMbx7MY+hSG3p3UxLveOV6iXWaKeT696G"
    "o0MEEyrfMVBlX86cNvS3mKbyhgo9H6661A+WRkeM7f0yd9er00BQ9KeNUFF8SPS/NO1MOdMvO9ONAApzFMBIs1l2vGfUKA5n"
    "SsrKNidZjLI41eDoXiKOkymHjpxsj3S2gArSLkHx7K61PMpjWZTLjdR0YO9/fzf7QhgnOV2DvWUtZx/glGf1nlOoOnD3/Zae"
    "UeMsztHhmNbIeDpUpr5nQL0/txkdbhZ2qpOLd9vQ/Yy+aoyqd2L+oQXLYqIDqHiZ8nFuz3yMz2vwvdvKT8DmPntndajxSqfc"
    "fvyYw/MHJYnFhYOSsk/orE42QJ0SVvikLWGDHlRV4uPePcLD+0E+vBMHDG+gYqestuuLipJ4JNcazT3UPpmsDrMY2avzaXpY"
    "fY7FmX3Gg1XJ4nkWZzt3+X+uEv9ydxROPwYa6gDq+vNJQFzdwXRE+Dri3FC2tgJIFc+1ZsU7WP+/K/8PZZmH7ql86KZ46NYr"
    "ER3rfJ5nlx2nhhg7dMvZ9Cnf+WdxJXtEcaJ9YefAppsZf8WW4S6dXtj6dR5IfbFYZrGCojtQmj/gRow1K32tOevj14MY63wT"
    "3X44/Pnspw9+Su9HW38Bf4eA7g=="))

# GET answer: an (inert) serialized-object stream, the invoker's usual fingerprint.
INVOKER_GET = SER_MAGIC + b"\x74\x00\x15NOCTIS_JBOSS_INVOKER_"

HOME_PAGE = (
    "<html><head><title>Welcome to JBoss AS</title></head>"
    "<body><h1>Welcome to JBoss</h1><p>JBoss Application Server</p></body></html>"
)


def _tc_string(buf, i):
    """Read a TC_STRING (0x74 + u16 length + bytes) at buf[i]; return (value, next_i)."""
    if i + 3 > len(buf) or buf[i] != 0x74:
        return None, i
    n = int.from_bytes(buf[i + 1:i + 3], "big")
    if i + 3 + n > len(buf):
        return None, i
    return buf[i + 3:i + 3 + n], i + 3 + n


def _invoker_call(body):
    """Return (method, arg) of the serialized InvokerTransformer, or None.

    InvokerTransformer's object fields serialize in name order: iArgs (Object[]),
    iMethodName (String), iParamTypes (Class[]). So after the Object[] class
    descriptor comes `x p <u32 count=1>`, the single argument string, then the method
    name string."""
    if not body.startswith(SER_MAGIC) or INVOKER_TRANSFORMER not in body:
        return None
    a = body.find(OBJECT_ARRAY)
    if a < 0:
        return None
    k = body.find(b"\x78\x70\x00\x00\x00\x01\x74", a)
    if k < 0:
        return None
    arg, nxt = _tc_string(body, k + 6)
    method, _ = _tc_string(body, nxt)
    if arg is None or method is None:
        return None
    return method, arg


# ObjectOutputStream header + class descriptor of org.jboss.invocation.MarshalledValue
# (Externalizable, block data), as written by the stub in gen/MarshalledValue.java.
MV_HEADER = bytes.fromhex(
    "aced0005737200246f72672e6a626f73732e696e766f636174696f6e2e4d61727368616c6c65645661"
    "6c7565eacce0d1f44ad08e0c00007870"
)
BLOCK = 1024  # ObjectOutputStream block-data buffer size


def _marshalled_value(inner):
    """Serialize MarshalledValue(inner) the way ObjectOutputStream does: writeInt(len),
    write(inner), writeInt(hash), cut into block-data records of at most 1024 bytes."""
    data = len(inner).to_bytes(4, "big") + inner + (0x4E4F4354).to_bytes(4, "big")
    out = bytearray(MV_HEADER)
    for i in range(0, len(data), BLOCK):
        part = data[i:i + BLOCK]
        if len(part) <= 0xFF:
            out += b"\x77" + len(part).to_bytes(1, "big")
        else:
            out += b"\x7a" + len(part).to_bytes(4, "big")
        out += part
    out += b"\x78"  # TC_ENDBLOCKDATA
    return bytes(out)


def _class_not_found(arg):
    """The vuln template with the placeholder class name replaced by `arg`."""
    return VULN_EXC.replace(PLACEHOLDER, b"\x74" + len(arg).to_bytes(2, "big") + arg, 1)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # needed for chunked replies

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_chunked(self, body, ct=SER_CT, size=0x800):
        """200 with Transfer-Encoding: chunked, as Tomcat does for a large servlet reply."""
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        for i in range(0, len(body), size):
            part = body[i:i + size]
            self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def do_GET(self):
        path = self._path()
        if path in INVOKER_PATHS:
            self._send(200, INVOKER_GET, ct=SER_CT)
        elif path == "/":
            self._send(200, HOME_PAGE, ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path = self._path()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path not in INVOKER_PATHS:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
            return
        call = _invoker_call(body)
        if call is None:
            # Not a commons-collections gadget: readObject fails / cast fails.
            self._send(500, "java.lang.ClassCastException", ct=SER_CT)
        elif not VULN_MODE:
            # CC 3.2.2 refuses to deserialize InvokerTransformer at all.
            self._send_chunked(_marshalled_value(PATCHED_EXC))
        elif call[0] == b"forName" and call[1].startswith(b"Noctis"):
            # CC 3.1: the chain runs Class.forName(<arg>) -> ClassNotFoundException.
            self._send_chunked(_marshalled_value(_class_not_found(call[1])))
        else:
            # Any other method is never executed by this mock.
            self._send(500, "java.lang.ClassCastException", ct=SER_CT)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
