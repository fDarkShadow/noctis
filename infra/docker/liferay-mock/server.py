#!/usr/bin/env python3
# Mock for CVE-2020-7961 (Liferay Portal unauthenticated JSONWS deserialization).
#
# Replies are copied from Liferay's own binding code (portal-impl.jar of the
# 7.2.0 GA1 and 7.2.1 GA2 images, driven in-process with c3p0 0.9.5.3) and
# rendered as JSONWebServiceServiceAction does (JSONFactoryUtil.serializeThrowable):
#
#   GET  /api/jsonws/<x>   -> 404 "No JSON web service action with path /<x> and
#                             method GET for null" (both modes — fixed releases
#                             answer the same, so it proves nothing)
#   POST /api/jsonws/expandocolumn/update-column with
#        defaultData:com.mchange.v2.c3p0.WrapperConnectionPoolDataSource={"userOverridesAsString":"HexAsciiSerializedMap:<hex>;"}
#     vuln    -> 500 PropertyVetoException "Failed to parse stringified
#                userOverrides. HexAsciiSerializedMap:<hex>;". When <hex> is a
#                well-formed serialized c3p0 PoolBackedDataSource carrying a
#                javax.naming.Reference (the stream c3p0's own writeObject
#                produces), the mock does what c3p0's ReferenceableUtils does
#                with it: one HTTP GET of the factory location (a URL without a
#                trailing "/" is fetched as a jar; with one, <class>.class is
#                fetched under it). Anything else — a raw "aced0005:ldap://…",
#                a truncated stream, bad length fields — fetches nothing.
#     patched -> 500 "com.mchange.v2.c3p0.WrapperConnectionPoolDataSource is not
#                allowed to be instantiated" (7.2.1 GA2 whitelist), no fetch.
#
# LIFERAY_MODE: vuln | patched (default patched).
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlparse
from mocklib import serve

MODE = os.environ.get("LIFERAY_MODE", "patched")

C3P0 = "com.mchange.v2.c3p0.WrapperConnectionPoolDataSource"
HASM = "HexAsciiSerializedMap"

# c3p0 0.9.5.3 PoolBackedDataSource -> ReferenceIndirector$ReferenceSerialized ->
# javax.naming.Reference stream up to the Reference's classFactory string, and
# the tail after classFactoryLocation (className back-reference + block data).
GADGET_PRE = bytes.fromhex("aced000573720028636f6d2e6d6368616e67652e76322e633370302e506f6f6c4261636b656444617461536f75726365de22cd6cc7ff7fa802000078720035636f6d2e6d6368616e67652e76322e633370302e696d706c2e4162737472616374506f6f6c4261636b656444617461536f75726365000000000000000103000078720031636f6d2e6d6368616e67652e76322e633370302e696d706c2e506f6f6c4261636b656444617461536f757263654261736500000000000000010300084900106e756d48656c706572546872656164734c0018636f6e6e656374696f6e506f6f6c44617461536f757263657400244c6a617661782f73716c2f436f6e6e656374696f6e506f6f6c44617461536f757263653b4c000e64617461536f757263654e616d657400124c6a6176612f6c616e672f537472696e673b4c000a657874656e73696f6e7374000f4c6a6176612f7574696c2f4d61703b4c0014666163746f7279436c6173734c6f636174696f6e71007e00044c000d6964656e74697479546f6b656e71007e00044c00037063737400224c6a6176612f6265616e732f50726f70657274794368616e6765537570706f72743b4c00037663737400224c6a6176612f6265616e732f5665746f61626c654368616e6765537570706f72743b7870770200017372003d636f6d2e6d6368616e67652e76322e6e616d696e672e5265666572656e6365496e6469726563746f72245265666572656e636553657269616c697a6564621985d0d12ac2130200044c000b636f6e746578744e616d657400134c6a617661782f6e616d696e672f4e616d653b4c0003656e767400154c6a6176612f7574696c2f486173687461626c653b4c00046e616d6571007e000a4c00097265666572656e63657400184c6a617661782f6e616d696e672f5265666572656e63653b7870707070737200166a617661782e6e616d696e672e5265666572656e6365e8c69ea2a8e98d090200044c000561646472737400124c6a6176612f7574696c2f566563746f723b4c000c636c617373466163746f727971007e00044c0014636c617373466163746f72794c6f636174696f6e71007e00044c0009636c6173734e616d6571007e00047870737200106a6176612e7574696c2e566563746f72d9977d5b803baf010300034900116361706163697479496e6372656d656e7449000c656c656d656e74436f756e745b000b656c656d656e74446174617400135b4c6a6176612f6c616e672f4f626a6563743b78700000000000000000757200135b4c6a6176612e6c616e672e4f626a6563743b90ce589f1073296c02000078700000000a7070707070707070707078")
GADGET_SUF = bytes.fromhex("71007e001670707070770400000000787702000178")


def _throwable(message, exc_type, root=None):
    body = {"exception": message, "throwable": exc_type + ": " + message}
    if root:
        body["rootCause"] = {"message": root[0], "type": root[1]}
    body["error"] = {"message": message, "type": exc_type}
    return json.dumps(body, separators=(",", ":"))


def _read_tc_string(buf, off):
    """TC_STRING (0x74) + u16 length + UTF bytes -> (text, next offset) or None."""
    if off + 3 > len(buf) or buf[off] != 0x74:
        return None
    n = int.from_bytes(buf[off + 1:off + 3], "big")
    end = off + 3 + n
    if end > len(buf):
        return None
    try:
        return buf[off + 3:end].decode("utf-8"), end
    except UnicodeDecodeError:
        return None


def _factory_location(hexstr):
    """Return (classFactory, classFactoryLocation) when hexstr is a complete,
    well-formed c3p0 reference gadget stream, else None."""
    try:
        buf = bytes.fromhex(hexstr)
    except ValueError:
        return None
    if not buf.startswith(GADGET_PRE):
        return None
    a = _read_tc_string(buf, len(GADGET_PRE))
    if not a:
        return None
    b = _read_tc_string(buf, a[1])
    if not b or buf[b[1]:] != GADGET_SUF:
        return None
    return a[0], b[0]


def _reference_to_object(cls, loc):
    """Model ReferenceableUtils.referenceToObject: URLClassLoader on loc, then
    Class.forName(cls). A jar URL is downloaded; a directory URL is probed for
    the class file. The scanner serves no class, so nothing is loaded."""
    if not loc.startswith("http://"):
        return
    url = loc + cls.replace(".", "/") + ".class" if loc.endswith("/") else loc
    try:
        urllib.request.urlopen(url, timeout=5).read(65536)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _no_action(self, path, method):
        msg = "No JSON web service action with path %s and method %s for null" % (path, method)
        self._send(404, _throwable(
            msg, "com.liferay.portal.kernel.jsonwebservice.NoSuchJSONWebServiceException"))

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/api/jsonws/"):
            self._no_action(path[len("/api/jsonws"):], "GET")
            return
        self._send(404, "<html><body>Not Found</body></html>", "text/html")

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""
        if not path.startswith("/api/jsonws/"):
            self._send(404, "<html><body>Not Found</body></html>", "text/html")
            return
        if path != "/api/jsonws/expandocolumn/update-column":
            self._no_action(path[len("/api/jsonws"):], "POST")
            return

        params = dict(parse_qsl(raw, keep_blank_values=True))
        typed = params.get("defaultData:" + C3P0)
        if typed is None:
            # Plain update-column call: guests fail the service permission check.
            self._send(403, _throwable(
                "User 0 must have UPDATE permission",
                "com.liferay.portal.kernel.security.auth.PrincipalException"))
            return

        if MODE != "vuln":
            msg = C3P0 + " is not allowed to be instantiated"
            self._send(500, _throwable(msg, "jodd.typeconverter.TypeConversionException"))
            return

        try:
            value = json.loads(typed).get("userOverridesAsString", "")
        except Exception:
            value = ""
        if not isinstance(value, str) or not value.startswith(HASM):
            self._send(500, _throwable("Unable to deserialize object", "java.lang.IllegalArgumentException"))
            return
        # C3P0ImplUtils.parseUserOverridesAsString: strip "HexAsciiSerializedMap"
        # + one separator char, and the last char.
        gadget = _factory_location(value[len(HASM) + 1:-1])
        if gadget:
            _reference_to_object(*gadget)
        veto = "Failed to parse stringified userOverrides. " + value
        msg = "<--- java.beans.PropertyVetoException: " + veto
        self._send(500, _throwable(msg, "jodd.json.JsonException",
                                   (veto, "java.beans.PropertyVetoException")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
