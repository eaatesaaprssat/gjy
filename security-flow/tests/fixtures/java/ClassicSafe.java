package fixture;

import java.net.URL;
import javax.net.ssl.SSLContext;
import io.jsonwebtoken.Jwts;

class ClassicSafe {
    Object verify(String token, byte[] key) throws Exception {
        Object claims = Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody();
        SSLContext.getInstance("TLSv1.3");
        new URL("https://example.test").openConnection();
        return claims;
    }
}
