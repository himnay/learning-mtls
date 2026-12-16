package com.org.mtls.jwt.testing;

import com.sun.net.httpserver.HttpServer;
import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTCreator;
import com.auth0.jwt.algorithms.Algorithm;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Stands in for Keycloak in tests: a JDK {@link HttpServer} on a random port that serves
 * {@code /realms/mtls-demo/.well-known/openid-configuration} and the realm's JWKS, plus helpers
 * that sign Keycloak-shaped access tokens (Auth0 java-jwt) with the published keys.
 */
public final class FakeIssuer implements AutoCloseable {

    private static final String REALM_PATH = "/realms/mtls-demo";

    private final HttpServer server;
    private final String issuer;
    private final Map<String, KeyPair> published = new ConcurrentHashMap<>();
    private final AtomicInteger jwksRequests = new AtomicInteger();
    private final String encryptionKid = "enc-" + UUID.randomUUID();
    private final RSAPublicKey encryptionKey = (RSAPublicKey) generateRsaKeyPair().getPublic();

    private FakeIssuer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort() + REALM_PATH;
        server.createContext(REALM_PATH + "/.well-known/openid-configuration", exchange -> respond(exchange,
                "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + "/protocol/openid-connect/certs\"}"));
        server.createContext(REALM_PATH + "/protocol/openid-connect/certs", exchange -> {
            jwksRequests.incrementAndGet();
            respond(exchange, jwks());
        });
        server.start();
    }

    public static FakeIssuer start() {
        try {
            return new FakeIssuer();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public String issuer() {
        return issuer;
    }

    /** How many times the JWKS was downloaded. */
    public int jwksRequests() {
        return jwksRequests.get();
    }

    /** Generates an RSA key pair, publishes its public half in the JWKS under a new kid and returns the kid. */
    public String publishNewKey() {
        String kid = UUID.randomUUID().toString();
        published.put(kid, generateRsaKeyPair());
        return kid;
    }

    /** A key pair that is never published: tokens signed with it name a kid the issuer does not know. */
    public static KeyPair unpublishedKey() {
        return generateRsaKeyPair();
    }

    /** kid of the use=enc key that is always in the JWKS, as in Keycloak's. */
    public String encryptionKid() {
        return encryptionKid;
    }

    public void unpublish(String kid) {
        published.remove(kid);
    }

    public KeyPair keyPair(String kid) {
        return published.get(kid);
    }

    /** A client-credentials token like Keycloak's, signed with the published key {@code kid}. */
    public String token(String kid, String clientId, String audience, String scope) {
        return token(kid, builder -> builder.withClaim("azp", clientId).withAudience(audience).withClaim("scope", scope));
    }

    /**
     * A token bound to a client certificate (RFC 8705 section 3.1), as Keycloak issues it when the client
     * fetched it over mTLS: {@code cnf.x5t#S256} = the certificate's SHA-256 thumbprint.
     */
    public String boundToken(String kid, String clientId, String audience, String scope, String x5tS256) {
        return token(kid, builder -> builder.withClaim("azp", clientId).withAudience(audience).withClaim("scope", scope)
                .withClaim("cnf", Map.of("x5t#S256", x5tS256)));
    }

    /** Same, with full control over the claims; issuer, kid, sub, iat and a 5-minute exp are preset. */
    public String token(String kid, Consumer<JWTCreator.Builder> customizer) {
        return sign(kid, published.get(kid), customizer);
    }

    /** Signs with any key pair (published or not) under any kid, RS256. */
    public String sign(String kid, KeyPair keyPair, Consumer<JWTCreator.Builder> customizer) {
        Instant now = Instant.now();
        JWTCreator.Builder builder = JWT.create()
                .withKeyId(kid)
                .withIssuer(issuer)
                .withSubject(UUID.randomUUID().toString())
                .withIssuedAt(now)
                .withExpiresAt(now.plusSeconds(300));
        customizer.accept(builder);
        return builder.sign(Algorithm.RSA256((RSAPublicKey) keyPair.getPublic(), (RSAPrivateKey) keyPair.getPrivate()));
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** Keycloak-like JWKS: every published RSA key with use=sig, plus an encryption key that must be ignored. */
    private String jwks() {
        String sigKeys = published.entrySet().stream()
                .map(e -> rsaJwk(e.getKey(), (RSAPublicKey) e.getValue().getPublic(), "sig", "RS256"))
                .collect(Collectors.joining(","));
        String encKey = rsaJwk(encryptionKid, encryptionKey, "enc", "RSA-OAEP");
        return "{\"keys\":[" + (sigKeys.isEmpty() ? encKey : sigKeys + "," + encKey) + "]}";
    }

    private static String rsaJwk(String kid, RSAPublicKey key, String use, String alg) {
        return "{\"kid\":\"%s\",\"kty\":\"RSA\",\"alg\":\"%s\",\"use\":\"%s\",\"n\":\"%s\",\"e\":\"%s\"}"
                .formatted(kid, alg, use, base64Url(key.getModulus().toByteArray()), base64Url(key.getPublicExponent().toByteArray()));
    }

    /** Unsigned big-endian, as JWK wants: drop BigInteger's sign byte. */
    private static String base64Url(byte[] bytes) {
        byte[] unsigned = bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(unsigned);
    }

    private static KeyPair generateRsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
