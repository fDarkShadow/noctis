#!/usr/bin/env python3
"""Arista EOS mock for CVE-2026-73453: P4Runtime Capabilities (gRPC over HTTP/2) and SNMP sysDescr.

HTTP:80 speaks cleartext HTTP/2 (prior knowledge), HTTPS:443 HTTP/2 over TLS; SNMP on 161/udp.
ARISTA_MODE: vuln (EOS 4.35.5M), patched (4.35.6M), authz (affected, P4Runtime refuses the call),
linux (P4Runtime answers, the SNMP agent is not Arista).
"""
import os
import socket
import ssl
import threading

import h2.config
import h2.connection
import h2.events

MODE = os.environ.get("ARISTA_MODE", "patched")
CAPABILITIES = "/p4.v1.P4Runtime/Capabilities"
VERSION = "4.35.6M" if MODE == "patched" else "4.35.5M"
SYSDESCR = ("Linux switch 6.1.0" if MODE == "linux"
            else "Arista Networks EOS version %s running on an Arista Networks vEOS-lab" % VERSION)


def capabilities(conn, stream):
    if MODE == "authz":
        conn.send_headers(stream, [(":status", "200"), ("content-type", "application/grpc"),
                                   ("grpc-status", "7"), ("grpc-message", "permission denied")], end_stream=True)
        return
    # CapabilitiesResponse{p4runtime_api_version: "1.3.0"}
    message = b"\x0a\x051.3.0"
    conn.send_headers(stream, [(":status", "200"), ("content-type", "application/grpc")])
    conn.send_data(stream, b"\x00" + len(message).to_bytes(4, "big") + message)
    conn.send_headers(stream, [("grpc-status", "0")], end_stream=True)


def serve_h2(sock):
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    reqs = {}
    while True:
        data = sock.recv(65535)
        if not data:
            return
        for ev in conn.receive_data(data):
            if isinstance(ev, h2.events.RequestReceived):
                head = {k.decode() if isinstance(k, bytes) else k: v.decode() if isinstance(v, bytes) else v
                        for k, v in ev.headers}
                reqs[ev.stream_id] = [head, b""]
            elif isinstance(ev, h2.events.DataReceived):
                reqs[ev.stream_id][1] += ev.data
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id in reqs:
                head, body = reqs.pop(ev.stream_id)
                if head.get(":method") == "POST" and head.get(":path") == CAPABILITIES:
                    capabilities(conn, ev.stream_id)
                else:
                    conn.send_headers(ev.stream_id, [(":status", "404")], end_stream=True)
        sock.sendall(conn.data_to_send())


def handle(sock, ctx):
    try:
        if ctx:
            sock = ctx.wrap_socket(sock, server_side=True)
        sock.settimeout(30)
        serve_h2(sock)
    except Exception:
        pass
    finally:
        sock.close()


def listen(port, ctx):
    srv = socket.create_server(("0.0.0.0", port))
    while True:
        s, _ = srv.accept()
        threading.Thread(target=handle, args=(s, ctx), daemon=True).start()


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = []
    while n > 0:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)


def tlv(tag, content):
    return bytes([tag]) + enc_len(len(content)) + content


def read_tlv(buf, i):
    tag = buf[i]
    first = buf[i + 1]
    if first < 0x80:
        ln, j = first, i + 2
    else:
        nb = first & 0x7F
        ln = int.from_bytes(buf[i + 2:i + 2 + nb], "big")
        j = i + 2 + nb
    return tag, buf[j:j + ln], j + ln


def parse_request(data):
    _, seq, _ = read_tlv(data, 0)              # outer SEQUENCE
    i = 0
    vtag, vcontent, i = read_tlv(seq, i)        # version INTEGER
    version_raw = tlv(vtag, vcontent)
    ctag, ccontent, i = read_tlv(seq, i)        # community OCTET STRING
    community = ccontent.decode("latin1")
    community_raw = tlv(ctag, ccontent)
    _ptag, pcontent, _ = read_tlv(seq, i)       # PDU (0xA0 GetRequest)
    j = 0
    rtag, rcontent, j = read_tlv(pcontent, j)   # request-id
    reqid_raw = tlv(rtag, rcontent)
    _etag, _ec, j = read_tlv(pcontent, j)       # error-status
    _e2, _e2c, j = read_tlv(pcontent, j)        # error-index
    _vbltag, vbl, j = read_tlv(pcontent, j)     # varbind list SEQUENCE
    oids = []
    k = 0
    while k < len(vbl):
        _vbtag, vbcontent, k = read_tlv(vbl, k)  # varbind SEQUENCE
        otag, ocontent, _ = read_tlv(vbcontent, 0)  # OID
        oids.append(tlv(otag, ocontent))
    return version_raw, community, community_raw, reqid_raw, oids


def build_response(version_raw, community_raw, reqid_raw, oids):
    varbinds = b""
    for oid_raw in oids:
        varbinds += tlv(0x30, oid_raw + tlv(0x04, SYSDESCR.encode()))
    zero = tlv(0x02, b"\x00")
    pdu = tlv(0xA2, reqid_raw + zero + zero + tlv(0x30, varbinds))  # GetResponse
    return tlv(0x30, version_raw + community_raw + pdu)


def snmp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 161))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            version_raw, community, community_raw, reqid_raw, oids = parse_request(data)
        except Exception:
            continue
        if community == "public":
            s.sendto(build_response(version_raw, community_raw, reqid_raw, oids), addr)


if __name__ == "__main__":
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/certs/server.crt", "/certs/server.key")
    tls.set_alpn_protocols(["h2"])
    threading.Thread(target=listen, args=(443, tls), daemon=True).start()
    threading.Thread(target=snmp, daemon=True).start()
    listen(80, None)
