// Test-only sink: an HTTP endpoint that reads a UTF string then an object from the
// POSTed body with ObjectInputStream, as the Prime Infrastructure XMP data handler
// servlet does, and writes any exception back in a 200 reply. Run it with
// commons-collections 3.1/3.2.1 (vulnerable) or 3.2.2 (fixed) on the classpath:
//   java -cp .:commons-collections-3.2.1.jar Sink 18080
// Not part of the image.
import com.sun.net.httpserver.*;
import java.io.*; import java.net.*;
public class Sink {
  public static void main(String[] a) throws Exception {
    HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", Integer.parseInt(a[0])), 0);
    s.createContext("/xmp_data_handler_service/xmpDataOperationRequestServlet", ex -> {
      String out;
      try (ObjectInputStream in = new ObjectInputStream(ex.getRequestBody())) {
        in.readUTF();
        in.readObject();
        out = "OK";
      } catch (Throwable t) {
        StringWriter sw = new StringWriter(); t.printStackTrace(new PrintWriter(sw));
        out = sw.toString();
      }
      byte[] b = out.getBytes("UTF-8");
      ex.sendResponseHeaders(200, b.length);
      ex.getResponseBody().write(b); ex.close();
    });
    s.start();
  }
}
