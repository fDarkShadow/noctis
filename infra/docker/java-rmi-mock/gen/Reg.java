// Bare Java RMI registry used to record the mock's reply bodies (see GenRmiCall.java).
public class Reg { public static void main(String[] a) throws Exception {
  java.rmi.registry.LocateRegistry.createRegistry(Integer.parseInt(a[0]));
  System.out.println("ready"); Thread.sleep(Long.MAX_VALUE); } }
