package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.TokenType;
import vn.iotstar.exception.InvalidJwtException;
import vn.iotstar.exception.JwtExpiredException;

import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

@Service
public class JwtService {

    private static final String CLAIM_TOKEN_TYPE = "token_type";

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.refresh-expiration-time}")
    private long refreshExpiration;

    public String extractUsername(String token) {
        return extractClaim(token, JWTClaimsSet::getSubject);
    }

    public String extractJti(String token) {
        return extractClaim(token, JWTClaimsSet::getJWTID);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, JWTClaimsSet::getExpirationTime);
    }

    public String extractTokenType(String token) {
        return extractClaim(token, claims -> {
            Object val = claims.getClaim(CLAIM_TOKEN_TYPE);
            return val != null ? val.toString() : null;
        });
    }

    public boolean isAccessToken(String token) {
        return TokenType.ACCESS.name().equals(extractTokenType(token));
    }

    public boolean isRefreshToken(String token) {
        return TokenType.REFRESH.name().equals(extractTokenType(token));
    }

    public <T> T extractClaim(String token, Function<JWTClaimsSet, T> claimsResolver) {
        final JWTClaimsSet claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    public String generateToken(UserDetails userDetails) {
        return generateAccessToken(userDetails);
    }

    public String generateAccessToken(UserDetails userDetails) {
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put(CLAIM_TOKEN_TYPE, TokenType.ACCESS.name());
        return buildToken(extraClaims, userDetails, jwtExpiration);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put(CLAIM_TOKEN_TYPE, TokenType.REFRESH.name());
        return buildToken(extraClaims, userDetails, refreshExpiration);
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }

    private String buildToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expiration
    ) {
        try {
            long now = System.currentTimeMillis();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                    .type(JOSEObjectType.JWT)
                    .build();

            JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                    .subject(userDetails.getUsername())
                    .issuer("vn.iotstar")
                    .issueTime(new Date(now))
                    .expirationTime(new Date(now + expiration))
                    .jwtID(UUID.randomUUID().toString());

            if (extraClaims != null) {
                extraClaims.forEach(claimsBuilder::claim);
            }

            SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
            JWSSigner signer = new MACSigner(getSigningKeyBytes());
            signedJWT.sign(signer);

            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Không thể ký JWT bằng Nimbus JOSE+JWT", e);
        }
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        final JWTClaimsSet claims = extractAllClaims(token);
        final String username = claims.getSubject();
        final Date expiration = claims.getExpirationTime();
        return username != null
                && username.equals(userDetails.getUsername())
                && expiration != null
                && expiration.after(new Date());
    }

    private JWTClaimsSet extractAllClaims(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(getSigningKeyBytes());

            if (!signedJWT.verify(verifier)) {
                throw new InvalidJwtException("Chữ ký JWT không hợp lệ (Nimbus verify failed).");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            Date expiration = claims.getExpirationTime();
            if (expiration == null || expiration.before(new Date())) {
                throw new JwtExpiredException("JWT token đã hết hạn.");
            }

            return claims;
        } catch (ParseException e) {
            throw new InvalidJwtException("Định dạng JWT không hợp lệ: " + e.getMessage(), e);
        } catch (JOSEException e) {
            throw new InvalidJwtException("Lỗi xác thực chữ ký JWT: " + e.getMessage(), e);
        }
    }

    private byte[] getSigningKeyBytes() {
        return Base64.getDecoder().decode(secretKey);
    }
}
