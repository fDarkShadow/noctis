#!/usr/bin/env python3
"""Java RMI registry (JRMP on TCP 1099) mock — Commons-Collections deserialization.

Consumer: java-rmi/rmi-registry-commons-collections-deserialization-rce.

Pure byte-string simulation: nothing is deserialized, loaded or executed.

JRMP flow handled (StreamProtocol, as a real sun.rmi.transport.tcp endpoint):
  client  "JRMI" 00 02 4b                     → server 4e + u16 len + host + u32 port
  client  u16 len + host + u32 port (its endpoint, ignored)
  client  50 (Call) + Java serialization stream (ObjID, op, hash, arguments)
  server  51 (ReturnData) + aced0005 770f 02 ... serialized exception

The three reply bodies below are the exact bytes a real JDK 21 registry
(java.rmi.registry.LocateRegistry.createRegistry) sent back for the noctis
Registry.bind("noctis", <gadget>) call, generated with gen/ — the gadget is
HashSet -> TiedMapEntry -> LazyMap -> ChainedTransformer[ConstantTransformer(Class),
InvokerTransformer("forName", [String], ["NoctisXXXXXXXXXXXX"])]:

  vuln             commons-collections 3.1 + -Dsun.rmi.registry.registryFilter='*'
                   (or any pre-JEP 290 JDK): the chain runs while the arguments are
                   unmarshalled → FunctorException -> InvocationTargetException ->
                   ClassNotFoundException("NoctisXXXXXXXXXXXX"). The mock splices the
                   class name the scanner sent into that reply (forName only; any other
                   InvokerTransformer method is never "run").
  patched (filter) default JEP 290 registry filter: ServerException -> UnmarshalException
                   -> InvalidClassException "filter status: REJECTED" (RMI_PATCHED=filter,
                   default).
  patched (cc322)  commons-collections 3.2.2: UnsupportedOperationException
                   "Serialization support for ...InvokerTransformer is disabled"
                   (RMI_PATCHED=cc322).

RMI_DGC=codebase (with RMI_MODE=vuln) simulates a pre-7u21 endpoint whose DGC honours the
codebase annotation of an unknown argument class (CVE-2011-3556): the mock fetches the
annotation URL, as the RMI class loader would, then answers with the unmarshal error.
Consumer: java-rmi/CVE-2011-3556. Every other endpoint, or a patched mock, never fetches.

RMI_DELAY_MS delays the call reply (exercises the feed's late re-read).
"""
import base64
import os
import socket
import struct
import threading
import time
import urllib.request
import zlib

VULN = os.environ.get("RMI_MODE", "patched") == "vuln"
PATCHED_KIND = os.environ.get("RMI_PATCHED", "filter")
DELAY = int(os.environ.get("RMI_DELAY_MS", "0")) / 1000.0
PORT = int(os.environ.get("RMI_PORT", "1099"))
DGC_CODEBASE = VULN and os.environ.get("RMI_DGC", "") == "codebase"

# Call header: DGC ObjID (objNum 2, zero UID), op 0, interface hash of java.rmi.dgc.DGC.
DGC_HEADER = bytes.fromhex("77220000000000000002" + "00" * 18 + "f6b6898d8bf28643")
# SC_SERIALIZABLE, no fields, then the codebase annotation as a TC_STRING.
ANNOTATION_TAIL = b"\x02\x00\x00\x74"

PLACEHOLDER = b"\x74\x00\x12NoctisXXXXXXXXXXXX"
INVOKER = b"org.apache.commons.collections.functors.InvokerTransformer"
# InvokerTransformer fields are written in order iArgs, iMethodName, iParamTypes:
# ... Object[]{ TC_STRING <arg> } TC_STRING "forName" ...
FORNAME = b"\x74\x00\x07forName"
GADGET_CLASSES = (
    b"java.util.HashSet",
    b"org.apache.commons.collections.keyvalue.TiedMapEntry",
    b"org.apache.commons.collections.map.LazyMap",
    b"org.apache.commons.collections.functors.ChainedTransformer",
    INVOKER,
)

VULN_REPLY = zlib.decompress(base64.b64decode(
    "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"
))

FILTER_REPLY = zlib.decompress(base64.b64decode(
    "eNrtVktoXFUYPjN5OEmaR1ObaJM0QxwbavEmsbWQJlp0MmJkTGIyrYuA5cy9JzO3uS/POTeZZCFFEAUVunIhqOBGsCIuXGSh"
    "iLQVqyJ1oSutKN24EMSNCwn4/+fO3MzjpsnGlW5+zj33O9///s955oPfSct6d/yXT058S0js3bRIfngpJji55yJdoxq3TW2J"
    "8TXGMyWdedJ0nU+3bmx/Pnq5NU6IV6rGLTLblSzEbb321tyt25sjcRLLklaDSWpakhzOIn7Mok5hLFfk7jrNW2wKiQ4pItPV"
    "ZudDDuuSMNj9f1wp6wogeFYLITe3hx89MjV4rRES0n//xcOjk+tbXzeR5ixp0akv2PPkBRLPks7ArKeZELTAJOmtsm5JctMp"
    "TC2TdiGpvprjVAfE0eUaSOVHxmI2c+RUltwtfM/jQMiM0EYhSU9wzJemNZY1hQSXPU+S43VBS7q67nPOjKTpJIUKfFIWOaOG"
    "zyu6A+8adcefeGB6entkUkXCI4R0QhoH7nCCtl1/89jpn16Kk8TjpHXF5TaVs6TdMh0259t5xrOkW7eoEFmXGozPUVvFrTVL"
    "ugwGPzA+afxf3k2smBarQrXbTBZdo2bHNfwaTGewc55xAe6rTTAeXIi9AuEZFr6jaisIhXbOMXUqZFCRi2wF6ql+S0OHJUkY"
    "pvCo1IuwrFSoJG0PTWjj2sRJbULZ3Al6yJegZ6iiR3LqCM/lUstVVqkJSbrCrzJ9E/eVsb0oDu2QXfdweRhFH4r+CFD8K9B4"
    "VBklGGTblBvaY7oOJZN2Hcldy2IcHKvfKms+YLgL3FyDSBeYAR4pnjwNSrrKkmugZOAObikTJenAyJo6S1PLirL1PNCMNNJI"
    "3dNy6YWQTZKD1Z9lW7uK1DEsVm4vEcHflAX+U3vzpyAODtOxRZ5UnBwZ7pOkGRIxHmX4dyoTx8qwAxa18wZNAToVBY9dVvAj"
    "KAZQDKIYquO8WcW5W3abS+DRqMoKNrumu47qaEfiQIJGXnBdK1OCxEvwi/Q3bpaD1wa2Puvy1cDVelNeBC3aPrWkdmi00Ow6"
    "wtYxIOypGZ7AAvURLJSq+rOcDO9YkMYiVQkSqYztyQ2ccptb/R9Pv/f2rWAklcJ5hMk+59iUiyK1wuGXOPv+mc9+S2wqNKqI"
    "YWsyzl2e9CtomE6FJOUFHyeY8BHWAeXevVP5z1WXLGcFsINvwO0ULGZtz7qwtMrgLupr2AvdPBhVIz+o9Hej6IHIuJYxUx4y"
    "UegTVejdKGH47D0v9jtU9i5gGAq4HA6ZktEtj8uRsMpT0X1b2wqje/UgiuP/dufh8sGwzseiGweXE3s1Ay5PojhVB0JxGit5"
    "KHyvOGvUMg11E4a1fPXHv2688erKR+r106ZuUady6+E7JTw9n78IbQOPDUbt8LRx9fbq65N//xx2QhPUdD9crxLeA/Ackb44"
    "k1zMPJVJ5zIzYQ/0hQ60vAP4e2tVzDqeX9YDpd+wV546HYGSdJHpqxGRSfSryCyhyMHAwNkw5zoL3C1tzDChRxy56+WaI514"
    "RMVqF3zimxp8L+LnuWE6lG8EVkdl7NeaQx3qkAKPRxXBYA26fQcdAY79WQVGcSGqs5YVaBrFI/saICjO/j83/mNzw/sHVDfN"
    "oQ=="
))

CC322_REPLY = zlib.decompress(base64.b64decode(
    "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"
))


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        d = conn.recv(n - len(buf))
        if not d:
            raise OSError("eof")
        buf += d
    return buf


def read_call(conn):
    """Read the serialization stream after 0x50 until the client goes quiet."""
    data = b""
    conn.settimeout(1.0)
    try:
        while True:
            d = conn.recv(65536)
            if not d:
                break
            data += d
            if data.endswith(b"\x78\x78\x78") or len(data) > 1 << 20:
                break
    except socket.timeout:
        pass
    conn.settimeout(None)
    return data


def forname_arg(stream):
    """The Class.forName argument of the InvokerTransformer in the stream, else None."""
    # A real registry only reaches the transformer once the whole HashSet -> TiedMapEntry
    # -> LazyMap -> ChainedTransformer graph has been read (stream ends with the
    # TC_ENDBLOCKDATA of HashMap/LazyMap/HashSet).
    if not all(c in stream for c in GADGET_CLASSES) or not stream.endswith(b"\x78\x78\x78"):
        return None
    end = stream.index(FORNAME, stream.index(INVOKER))
    for start in range(end - 3, max(end - 3 - 0xFFFF, -1), -1):
        if stream[start] == 0x74 and struct.unpack(">H", stream[start + 1:start + 3])[0] == end - start - 3:
            return stream[start + 3:end]
    return None


def dgc_codebase(stream):
    """Codebase URL annotating the unknown VMID class of a DGC.clean() call, else None."""
    if DGC_HEADER not in stream[:64] or b"[Ljava.rmi.server.ObjID;" not in stream:
        return None
    i = stream.rfind(ANNOTATION_TAIL)
    if i < 0:
        return None
    (n,) = struct.unpack(">H", stream[i + 4:i + 6])
    url = stream[i + 6:i + 6 + n]
    return url.decode("latin-1") if url.startswith(b"http") and len(url) == n else None


def handle(conn, peer):
    try:
        if recv_exact(conn, 7) != b"JRMI\x00\x02\x4b":
            return
        host = peer[0].encode()
        conn.sendall(b"\x4e" + struct.pack(">H", len(host)) + host + struct.pack(">I", peer[1]))
        (n,) = struct.unpack(">H", recv_exact(conn, 2))
        recv_exact(conn, n + 4)                 # client endpoint, ignored
        if recv_exact(conn, 1) != b"\x50":      # not a Call (ping 0x52 etc.)
            return
        stream = read_call(conn)
        if not stream.startswith(b"\xac\xed\x00\x05"):
            return
        if DELAY:
            time.sleep(DELAY)
        if DGC_CODEBASE:
            url = dgc_codebase(stream)
            if url:
                try:
                    urllib.request.urlopen(url, timeout=5).read()
                except Exception:
                    pass                        # not a real JAR: the load fails, like the server's
            conn.sendall(FILTER_REPLY)
            time.sleep(1.0)
            return
        if VULN:
            arg = forname_arg(stream)
            if arg is None:
                reply = FILTER_REPLY            # nothing ran: a generic unmarshal error
            else:
                reply = VULN_REPLY.replace(
                    PLACEHOLDER, b"\x74" + struct.pack(">H", len(arg)) + arg)
        else:
            reply = CC322_REPLY if PATCHED_KIND == "cc322" else FILTER_REPLY
        conn.sendall(reply)
        time.sleep(1.0)                         # JRMP keeps the connection for reuse
    except (OSError, struct.error):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, peer = srv.accept()
        threading.Thread(target=handle, args=(c, peer), daemon=True).start()


if __name__ == "__main__":
    main()
