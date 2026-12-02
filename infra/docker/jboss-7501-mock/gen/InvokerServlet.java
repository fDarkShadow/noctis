// Offline stand-in for JBoss InvokerServlet (compile in package dir org/jboss/invocation/http/servlet/).
package org.jboss.invocation.http.servlet;
import java.io.*;
// Offline stand-in for JBoss InvokerServlet.processRequest(): readObject() the POST body,
// and on failure serialize the thrown exception back (as the real servlet does).
public class InvokerServlet {
  static Object processRequest(byte[] b) {
    try { return new ObjectInputStream(new ByteArrayInputStream(b)).readObject(); }
    catch (Throwable t) { return t; }
  }
  public static void main(String[] a) throws Exception {
    String hex = new BufferedReader(new InputStreamReader(System.in)).readLine().trim();
    byte[] b = new byte[hex.length()/2];
    for (int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(hex.substring(2*i,2*i+2),16);
    Object resp = processRequest(b);
    ByteArrayOutputStream bo = new ByteArrayOutputStream();
    new ObjectOutputStream(bo).writeObject(resp);
    StringBuilder sb = new StringBuilder();
    for (byte x : bo.toByteArray()) sb.append(String.format("%02x", x));
    System.out.println(sb);
    System.err.println("THROWN: " + resp);
  }
}
