// Test-only real-JVM sink for CVE-2016-3737 (see README.md): reproduces jboss-remoting
// ServletServerInvoker.processRequest for a binary POST — ObjectInputStream.readObject() on
// the body, then a cast to the invocation request type. Exceptions reach the error page.
package sink;
import javax.servlet.http.*; import java.io.*;
public class ServerInvokerServlet extends HttpServlet {
  public static class InvocationRequest implements Serializable {}
  protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    try {
      Object o = new ObjectInputStream(req.getInputStream()).readObject();
      InvocationRequest ir = (InvocationRequest) o;
      resp.setStatus(204);
    } catch (ClassNotFoundException e) {
      resp.sendError(500, "Error processing invocation request due to class not being found.  " + e.getMessage());
    }
  }
}
