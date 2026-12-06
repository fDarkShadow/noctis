// Real-JVM check of the CVE-2016-5229 probe body: deserializes the file given as argument
//   javac Sink.java; java -cp .:commons-collections-3.1.jar Sink body.bin
// 3.1 / 3.2.1 -> FunctorException naming the marker; 3.2.2 -> UnsupportedOperationException. Not part of the image.
import java.io.*;
public class Sink { public static void main(String[] a) throws Exception {
 try { new ObjectInputStream(new FileInputStream(a[0])).readObject(); System.out.println("no exception"); }
 catch (Throwable t) { System.out.println(t); } } }
