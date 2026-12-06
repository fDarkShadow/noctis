# CVE-2020-7961 gadget + real-binding harness

Not part of the mock image (the Dockerfiles copy `server.py` only).

- `Gen.java` — writes the c3p0 `PoolBackedDataSource` → `ReferenceIndirector$ReferenceSerialized`
  → `javax.naming.Reference` stream with c3p0's own `writeObject`.
  `java -cp .:c3p0.jar:mchange-commons-java.jar Gen <factoryClass> <factoryLocation>` prints the hex.
  The feed's `build-gadget` prefix is the stream up to the `classFactory` string; the suffix
  `71007e0016…78` follows `classFactoryLocation`.
- `Sink.java` + `Svc.java` — drive Liferay's real JSONWS binding in-process
  (`JSONWebServiceActionParameters`, `JSONWebServiceActionImpl`, `JSONFactoryImpl` from
  `portal-impl.jar`) with a form body, and print the reply body as
  `JSONWebServiceServiceAction` renders it (`JSONFactoryUtil.serializeThrowable`).

Classpath: `tomcat/lib/servlet-api.jar`, `tomcat/lib/ext/*.jar`, `webapps/ROOT/WEB-INF/lib/*.jar`
taken from `vulhub/liferay-portal:7.2.0-ga1` (vulnerable) or `liferay/portal:7.2.1-ga2` (fixed)
with `docker save` (the images are never run). Run on the images' own Zulu 8
(`usr/lib/jvm/zulu-8`, musl). Compile with `javac -g -parameters`.

Results with the exact bodies noctis sends:

| | in-band probe | OOB gadget |
|---|---|---|
| 7.2.0 GA1 | 500 `PropertyVetoException: Failed to parse stringified userOverrides. HexAsciiSerializedMap:<hex>;` | same reply + `GET /<oob_token>` on the OOB listener |
| 7.2.1 GA2 | 500 `…WrapperConnectionPoolDataSource is not allowed to be instantiated` | same, no request |
