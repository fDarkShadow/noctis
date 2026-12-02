package org.jboss.invocation;
import java.io.*;
// Stub with the same wire layout as JBoss's MarshalledValue (Externalizable:
// writeInt(length), write(serializedForm), writeInt(hashCode)).
public class MarshalledValue implements Externalizable {
  private static final long serialVersionUID = -1527598981234110322L;
  byte[] f; int h;
  public MarshalledValue() {}
  public MarshalledValue(byte[] f, int h) { this.f = f; this.h = h; }
  public void writeExternal(ObjectOutput o) throws IOException { o.writeInt(f.length); o.write(f); o.writeInt(h); }
  public void readExternal(ObjectInput i) throws IOException { f = new byte[i.readInt()]; i.readFully(f); h = i.readInt(); }
  public static void main(String[] a) throws Exception {
    byte[] inner = new byte[Integer.parseInt(a[0])];
    ByteArrayOutputStream bo = new ByteArrayOutputStream();
    new ObjectOutputStream(bo).writeObject(new MarshalledValue(inner, 0x11223344));
    StringBuilder sb = new StringBuilder(); for (byte x : bo.toByteArray()) sb.append(String.format("%02x", x));
    System.out.println(sb);
  }
}
