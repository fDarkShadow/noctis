#!/usr/bin/env python3
"""Feast feature registry mock (gRPC over HTTP/2) for CVE-2026-56121.

HTTP:80 speaks cleartext HTTP/2 (prior knowledge), HTTPS:443 HTTP/2 over TLS (ALPN h2).
POST /feast.registry.RegistryServer/ApplyFeatureView is answered with a trailers-only gRPC error,
worded as the real server (checked on Feast 0.62.0 and 0.63.0).

FEAST_MODE:
  vuln     the pickled function is "loaded": int() of the marker fails, the error quotes it
  patched  (default) a view without source is refused before any function is loaded
  auth     the call is rejected for lack of a token
Anything else is answered 404.
"""
import os
import re
import socket
import ssl
import threading

import h2.config
import h2.connection
import h2.events

MODE = os.environ.get("FEAST_MODE", "patched")
APPLY = "/feast.registry.RegistryServer/ApplyFeatureView"


def reply(body):
    if MODE == "auth":
        return "2", "Error in service handler!"
    m = re.search(rb"cbuiltins\nint\n\(S'([^']*)'\ntR\.", body)
    if MODE == "vuln" and m:
        return "2", ("Exception calling application: invalid literal for int() with base 10: '%s'"
                     % m.group(1).decode("latin-1"))
    return "2", ("Exception calling application: Either 'sources' or 'input_schema' must be provided "
                 "for OnDemandFeatureView.")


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
                if head.get(":method") == "POST" and head.get(":path") == APPLY:
                    status, message = reply(body)
                    conn.send_headers(ev.stream_id, [(":status", "200"), ("content-type", "application/grpc"),
                                                     ("grpc-status", status), ("grpc-message", message)],
                                      end_stream=True)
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


if __name__ == "__main__":
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/certs/server.crt", "/certs/server.key")
    tls.set_alpn_protocols(["h2"])
    threading.Thread(target=listen, args=(443, tls), daemon=True).start()
    listen(80, None)
