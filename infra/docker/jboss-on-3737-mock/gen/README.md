# Test-only generator and real-JVM sink (not part of the image)

`GenGadget.java` prints the serialized probe body (HashSet → TiedMapEntry → LazyMap →
InvokerTransformer(<marker>, [], [])) whose bytes the feed splices around the marker:

    javac -cp commons-collections-3.1.jar GenGadget.java
    java -cp .:commons-collections-3.1.jar GenGadget NoctisXXXXXXXXXXX

`ServerInvokerServlet.java` reproduces jboss-remoting `ServletServerInvoker.processRequest`
for a binary POST (ObjectInputStream.readObject() on the body, then a cast to the
invocation request type; anything else escapes to the container error page). Deployed in a
real `tomcat:9.0-jdk8` as `webapps/jboss-remoting-servlet-invoker` (servlet mapped to
`/ServerInvokerServlet/*`) with `WEB-INF/lib/commons-collections-3.1.jar` it answers the
feed's probe with a 500 page carrying
`InvokerTransformer: The method &#39;<marker>&#39; on &#39;class java.lang.String&#39; does not exist`;
with `commons-collections-3.2.2.jar` the page carries the
`UnsupportedOperationException: Serialization support for ...InvokerTransformer is disabled`
message instead. The mock's reply texts are taken from these two runs.
