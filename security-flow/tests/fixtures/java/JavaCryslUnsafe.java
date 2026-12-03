package fixture;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import io.jsonwebtoken.Jwts;
import org.apache.commons.net.ftp.FTPClient;
import org.apache.commons.net.telnet.TelnetClient;

import javax.net.ssl.SSLContext;

public final class JavaCryslUnsafe {
    private JavaCryslUnsafe() {
    }

    public static void main(String[] args) throws Exception {
        String token = args.length == 0 ? "header.payload.signature" : args[0];

        Jwts.parser().unsecured().build().parseUnsecuredClaims(token);
        JWT.decode(token);
        Algorithm.none();
        SignedJWT.parse(token).getJWTClaimsSet();
        JWTParser.parse(token).getJWTClaimsSet();
        new FTPClient();
        new TelnetClient();
        SSLContext.getInstance("TLSv1");
    }
}
