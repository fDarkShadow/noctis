import java.lang.reflect.*;
import java.util.*;
import javax.servlet.http.HttpServletRequest;
import com.liferay.portal.jsonwebservice.*;
import com.liferay.portal.kernel.json.JSONFactoryUtil;
import com.liferay.portal.json.JSONFactoryImpl;
import com.liferay.portal.kernel.jsonwebservice.JSONWebServiceNaming;

// Drives Liferay's real JSONWS parameter binding (JSONWebServiceActionParameters +
// JSONWebServiceActionImpl from portal-impl.jar) with a form body, as
// /api/jsonws/expandocolumn/update-column would. args[0] = urlencoded body.
public class Sink {
  static Object stub(Class<?> c) {
    return Proxy.newProxyInstance(Sink.class.getClassLoader(), new Class[]{c}, (o,m,args) -> {
      Class<?> r = m.getReturnType();
      if (m.getName().equals("hashCode")) return 0;
      if (m.getName().equals("equals")) return o == args[0];
      if (r == boolean.class) return false;
      if (r == int.class || r == long.class) return r == int.class ? (Object)0 : (Object)0L;
      if (r.isArray()) return Array.newInstance(r.getComponentType(), 0);
      if (r.isInterface()) return stub(r);
      return null;
    });
  }
  public static void main(String[] a) throws Throwable {
    com.liferay.registry.RegistryUtil.setRegistry((com.liferay.registry.Registry) stub(com.liferay.registry.Registry.class));
    com.liferay.portal.kernel.util.PropsUtil.setProps(new com.liferay.portal.util.PropsImpl());
    new JSONFactoryUtil().setJSONFactory(new JSONFactoryImpl());
    new com.liferay.portal.kernel.util.MethodParametersResolverUtil().setMethodParametersResolver(new com.liferay.portal.util.MethodParametersResolverImpl());
    final Map<String,String[]> p = new LinkedHashMap<>();
    for (String kv : a[0].split("&")) {
      int i = kv.indexOf('=');
      String k = java.net.URLDecoder.decode(kv.substring(0,i),"UTF-8"), v = java.net.URLDecoder.decode(kv.substring(i+1),"UTF-8");
      p.put(k, new String[]{v});
    }
    HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(Sink.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (o,m,args) -> {
      switch (m.getName()) {
        case "getParameterNames": return Collections.enumeration(p.keySet());
        case "getParameter": { String[] v = p.get(args[0]); return v==null?null:v[0]; }
        case "getParameterValues": return p.get(args[0]);
        case "getParameterMap": return p;
        case "getAttributeNames": return Collections.emptyEnumeration();
        case "getMethod": return "POST";
        case "getContentType": return "application/x-www-form-urlencoded";
        default: return null;
      }
    });
    Method m = Svc.class.getMethod("updateColumn", long.class, String.class, int.class, Object.class);
    JSONWebServiceActionConfig cfg = new JSONWebServiceActionConfig("", "", new Svc(), Svc.class, m, "/expandocolumn/update-column", "POST");
    JSONWebServiceActionParameters params = new JSONWebServiceActionParameters();
    params.collectAll(req, null, null, null);
    JSONWebServiceActionImpl act = new JSONWebServiceActionImpl(cfg, params, new JSONWebServiceNaming());
    try { System.out.println("RESULT " + act.invoke()); }
    catch (Throwable t) { Throwable u = (t instanceof InvocationTargetException) ? t.getCause() : t; System.out.println("BODY500 " + JSONFactoryUtil.serializeThrowable(u)); if (System.getenv("TRACE")==null) return; System.out.println("EXC " + t); for (Throwable c=t; c!=null; c=c.getCause()) { System.out.println("CAUSE " + c); for (StackTraceElement e : c.getStackTrace()) { String s=e.toString(); if (!s.startsWith("sun.")) System.out.println("   " + s); } } }
  }
}
