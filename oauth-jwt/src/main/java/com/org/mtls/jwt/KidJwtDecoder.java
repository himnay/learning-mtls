package com.org.mtls.jwt;

import com.auth0.jwk.InvalidPublicKeyException;
import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.NetworkException;
import com.auth0.jwk.RateLimitReachedException;
import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTDecodeException;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.exceptions.TokenExpiredException;
import com.auth0.jwt.interfaces.DecodedJWT;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Spring Security {@link JwtDecoder} built on Auth0 java-jwt + jwks-rsa instead of the default Nimbus decoder.
 *
 * <p>For every bearer token:
 * <ol>
 *   <li>decode the JWS header without trusting it and read {@code kid} and {@code alg};</li>
 *   <li>ask the {@link JwkProvider} for the key with that {@code kid} (from the issuer's JWKS);</li>
 *   <li>pick the java-jwt {@link Algorithm} from {@code alg} — only asymmetric RS256/384/512 or ES256/384/512,
 *       and only one that matches the key, so {@code alg: none} and the HS256-with-the-public-key
 *       trick are refused before any crypto;</li>
 *   <li>java-jwt verifies the signature, {@code iss}, {@code exp}/{@code nbf} (with clock skew) and that
 *       {@code exp} is present; this class checks that {@code aud} names one of our audiences;</li>
 *   <li>the header and payload JSON (parsed with Jackson) become a Spring {@link Jwt}, so
 *       {@code scope} → {@code SCOPE_*} authorities and {@code @AuthenticationPrincipal Jwt} work as usual;</li>
 *   <li>the {@linkplain #setJwtValidator extra validator}, if set, checks that {@link Jwt} — for example
 *       {@link CertificateBoundTokenValidator}: {@code cnf.x5t#S256} must match the client certificate (RFC 8705).</li>
 * </ol>
 * A bad token is a {@link BadJwtException}: the resource server answers {@code 401} with
 * {@code WWW-Authenticate: Bearer error="invalid_token"}. Keycloak being unreachable is a plain
 * {@link JwtException} — a server-side problem, not the caller's.
 */
public class KidJwtDecoder implements JwtDecoder {

    private static final TypeReference<Map<String, Object>> JSON_OBJECT = new TypeReference<>() {};
    private static final Set<String> TIME_CLAIMS = Set.of(JwtClaimNames.EXP, JwtClaimNames.IAT, JwtClaimNames.NBF);

    private final String issuer;
    private final Set<String> audiences;
    private final JwkProvider keys;
    private final long leewaySeconds;
    private final Clock clock;
    private final JsonMapper json = JsonMapper.builder().build();
    private OAuth2TokenValidator<Jwt> jwtValidator = jwt -> OAuth2TokenValidatorResult.success();

    /**
     * @param audiences names this API goes by; a token is accepted only if its {@code aud} holds one of them.
     *                  At least one is required: without it, tokens issued for any other API would pass
     */
    public KidJwtDecoder(String issuer, Collection<String> audiences, JwkProvider keys, Duration clockSkew, Clock clock) {
        if (audiences.isEmpty()) {
            throw new IllegalArgumentException("At least one audience is required");
        }
        this.issuer = issuer;
        this.audiences = Set.copyOf(audiences);
        this.keys = keys;
        this.leewaySeconds = clockSkew.toSeconds();
        this.clock = clock;
    }

    /**
     * Keycloak-style setup: keys via the issuer's discovery document, cached 10 h, 10 JWKS downloads at once
     * and then one every 6 s, 5 s timeouts, 60 s clock skew.
     */
    public static KidJwtDecoder forIssuer(String issuer, Collection<String> audiences) {
        IssuerJwkProvider keys = new IssuerJwkProvider(issuer, 10, Duration.ofHours(10), 10, Duration.ofSeconds(5));
        return new KidJwtDecoder(issuer, audiences, keys, Duration.ofSeconds(60), Clock.systemUTC());
    }

    /**
     * Checks run on the verified token after signature, {@code iss}, {@code exp} and {@code aud}, like
     * {@code NimbusJwtDecoder#setJwtValidator}. A failure becomes a {@link JwtValidationException}
     * (a {@link BadJwtException}: {@code 401 invalid_token}) carrying the validator's description.
     */
    public void setJwtValidator(OAuth2TokenValidator<Jwt> jwtValidator) {
        this.jwtValidator = Objects.requireNonNull(jwtValidator, "jwtValidator");
    }

    @Override
    public Jwt decode(String token) {
        DecodedJWT unverified;
        try {
            unverified = JWT.decode(token);
        } catch (JWTDecodeException e) {
            throw new BadJwtException("Malformed token: " + e.getMessage(), e);
        }

        String kid = unverified.getKeyId();
        if (kid == null || kid.isBlank()) {
            throw new BadJwtException("JWS header has no kid: cannot choose a verification key");
        }
        Jwk jwk = signingKey(kid);
        Algorithm algorithm = algorithm(unverified.getAlgorithm(), jwk);

        DecodedJWT verified;
        try {
            JWTVerifier verifier = ((JWTVerifier.BaseVerification) JWT.require(algorithm)
                    .withIssuer(issuer)
                    .withClaimPresence(JwtClaimNames.EXP)
                    .acceptLeeway(leewaySeconds))
                    .build(clock);
            verified = verifier.verify(unverified);
        } catch (TokenExpiredException e) {
            throw new BadJwtException("Jwt expired at " + e.getExpiredOn(), e);
        } catch (JWTVerificationException e) {
            throw new BadJwtException(e.getMessage(), e);
        }

        List<String> aud = verified.getAudience();
        if (aud == null || Collections.disjoint(aud, audiences)) {
            throw new BadJwtException("The aud claim is not valid");
        }

        Jwt jwt = Jwt.withTokenValue(token)
                .headers(h -> h.putAll(parse(verified.getHeader())))
                .claims(c -> c.putAll(toSpringClaims(parse(verified.getPayload()))))
                .build();

        OAuth2TokenValidatorResult result = jwtValidator.validate(jwt);
        if (result.hasErrors()) {
            Collection<OAuth2Error> errors = result.getErrors();
            throw new JwtValidationException(errors.iterator().next().getDescription(), errors);
        }
        return jwt;
    }

    private Jwk signingKey(String kid) {
        Jwk jwk;
        try {
            jwk = keys.get(kid);
        } catch (RateLimitReachedException e) {
            throw new BadJwtException("No signing key with kid '" + kid + "' cached, and the JWKS refresh rate limit is reached", e);
        } catch (NetworkException e) {
            throw new JwtException("Unable to download the issuer's JWKS: " + e.getMessage(), e);
        } catch (JwkException e) {
            throw new BadJwtException("No signing key with kid '" + kid + "' in the JWKS of " + issuer, e);
        }
        // Keycloak also publishes an RSA-OAEP key with use=enc: never a signature key
        if (jwk.getUsage() != null && !"sig".equals(jwk.getUsage())) {
            throw new BadJwtException("kid '" + kid + "' is a '" + jwk.getUsage() + "' key, not a signing key");
        }
        return jwk;
    }

    private static Algorithm algorithm(String alg, Jwk jwk) {
        if (jwk.getAlgorithm() != null && !jwk.getAlgorithm().equals(alg)) {
            throw new BadJwtException("kid '" + jwk.getId() + "' is a " + jwk.getAlgorithm() + " key, but the token says alg " + alg);
        }
        PublicKey key;
        try {
            key = jwk.getPublicKey();
        } catch (InvalidPublicKeyException e) {
            throw new BadJwtException("Unusable key for kid '" + jwk.getId() + "'", e);
        }
        Algorithm algorithm = switch (key) {
            case RSAPublicKey rsa when "RS256".equals(alg) -> Algorithm.RSA256(rsa, null);
            case RSAPublicKey rsa when "RS384".equals(alg) -> Algorithm.RSA384(rsa, null);
            case RSAPublicKey rsa when "RS512".equals(alg) -> Algorithm.RSA512(rsa, null);
            case ECPublicKey ec when "ES256".equals(alg) -> Algorithm.ECDSA256(ec, null);
            case ECPublicKey ec when "ES384".equals(alg) -> Algorithm.ECDSA384(ec, null);
            case ECPublicKey ec when "ES512".equals(alg) -> Algorithm.ECDSA512(ec, null);
            default -> null;
        };
        if (algorithm == null) {
            throw new BadJwtException("alg " + alg + " is not accepted for a " + key.getAlgorithm() + " key");
        }
        return algorithm;
    }

    private Map<String, Object> parse(String base64UrlJson) {
        return json.readValue(Base64.getUrlDecoder().decode(base64UrlJson), JSON_OBJECT);
    }

    /** Spring's {@link Jwt} wants {@code exp}/{@code iat}/{@code nbf} as {@code Instant}s and {@code aud} as a list. */
    private static Map<String, Object> toSpringClaims(Map<String, Object> claims) {
        Map<String, Object> converted = new LinkedHashMap<>();
        claims.forEach((name, value) -> converted.put(name,
                TIME_CLAIMS.contains(name) && value instanceof Number seconds ? Instant.ofEpochSecond(seconds.longValue())
                        : JwtClaimNames.AUD.equals(name) && value instanceof String single ? List.of(single)
                        : value));
        return converted;
    }
}
