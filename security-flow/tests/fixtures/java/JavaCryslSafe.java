package fixture;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;

import javax.crypto.SecretKey;

public final class JavaCryslSafe {
    private JavaCryslSafe() {
    }

    public static void verify(String token, SecretKey key, JWSVerifier nimbusVerifier) throws Exception {
        Jws<?> jjwt = Jwts.parser()
                .verifyWith(key)
                .requireIssuer("trusted-issuer")
                .build()
                .parseSignedClaims(token);

        Algorithm algorithm = Algorithm.HMAC256(System.getenv("JWT_SECRET"));
        DecodedJWT auth0 = JWT.require(algorithm)
                .withIssuer("trusted-issuer")
                .build()
                .verify(token);

        SignedJWT signedJWT = SignedJWT.parse(token);
        if (!signedJWT.verify(nimbusVerifier)) {
            throw new SecurityException("JWT signature validation failed");
        }
        JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

        if (jjwt == null || auth0 == null || claims == null) {
            throw new SecurityException("JWT validation failed");
        }
    }
}
