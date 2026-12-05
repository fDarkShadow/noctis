// Generates the CVE-2016-1291 probe body used by
// tests/vulnerabilities/cisco-prime-infrastructure/CVE-2016-1291.yaml:
//   writeUTF("I had something for this...")   (the servlet reads a UTF string first)
//   writeObject(HashSet{TiedMapEntry(LazyMap(InvokerTransformer(<marker>, [], [])))})
// Deserializing it makes commons-collections <= 3.2.1 look up a public method named
// <marker> on a String: it does not exist, so nothing runs, and the FunctorException
// message names the marker. Prints the ObjectOutputStream bytes as hex.
//   javac -cp commons-collections-3.1.jar GenGadget.java
//   java -cp .:commons-collections-3.1.jar GenGadget NoctisXXXXXXXXXXX
// Not part of the image.
import org.apache.commons.collections.*;
import org.apache.commons.collections.functors.*;
import org.apache.commons.collections.map.LazyMap;
import org.apache.commons.collections.keyvalue.TiedMapEntry;
import java.io.*; import java.util.*; import java.lang.reflect.*;
public class GenGadget {
  public static void main(String[] a) throws Exception {
    Transformer real = new InvokerTransformer(a[0], new Class[0], new Object[0]);
    Map lazy = LazyMap.decorate(new HashMap(), new ConstantTransformer(1));
    TiedMapEntry tme = new TiedMapEntry(lazy, "noctis");
    HashSet set = new HashSet(1);
    set.add(tme);
    lazy.remove("noctis");
    Field f = LazyMap.class.getDeclaredField("factory");
    f.setAccessible(true); f.set(lazy, real);
    ByteArrayOutputStream bo = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(bo);
    oos.writeUTF("I had something for this...");
    oos.writeObject(set);
    oos.flush();
    StringBuilder sb = new StringBuilder();
    for (byte b : bo.toByteArray()) sb.append(String.format("%02x", b));
    System.out.println(sb);
  }
}
