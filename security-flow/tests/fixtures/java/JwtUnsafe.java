package fixture;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;

class JwtUnsafe {
    public static void main(String[] args) {
        new JwtUnsafe().parse(args.length == 0 ? "token" : args[0]);
    }

    Claims parse(String token) {
        return Jwts.parser().parseClaimsJwt(token).getBody();
    }
}
