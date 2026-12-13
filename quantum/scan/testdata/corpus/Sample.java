// Labelled corpus Java fixture exercising JCA key pair, digest, and SSLContext calls.
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.net.ssl.SSLContext;

public class Sample {
    public void run() throws Exception {
        KeyPairGenerator.getInstance("RSA");
        MessageDigest.getInstance("MD5");
        SSLContext.getInstance("TLSv1.1");
    }
}
