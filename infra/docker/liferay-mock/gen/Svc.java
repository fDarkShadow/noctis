public class Svc {
  public Object updateColumn(long columnId, String name, int type, Object defaultData) {
    return "INVOKED defaultData=" + (defaultData == null ? "null" : defaultData.getClass().getName());
  }
}
