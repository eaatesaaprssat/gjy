public class Demo {
    static void requireAdmin() { }
    static void exportPrivateKey() { }
    static void safe() { requireAdmin(); exportPrivateKey(); }
    static void unsafe(boolean admin) { if (admin) requireAdmin(); exportPrivateKey(); }
    static String readSecret() { return "secret"; }
    static class S3Client { void putObject(String request, String body) {} }
    static void upload() { String secret = readSecret(); new S3Client().putObject("request", secret); }
}
