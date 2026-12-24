package com.org.mtls.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.org.mtls.jwt.testing.FakeIssuer;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.KeyPair;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;

class KidJwtDecoderTest {

    private static final long REFRESHES_PER_MINUTE = 3;
    private static final Duration TIMEOUT = Duration.ofSeconds(1);

    private FakeIssuer issuer;
    private String kid;
    private final AtomicReference<Instant> now = new AtomicReference<>(Instant.now());
    private KidJwtDecoder decoder;

    @BeforeEach
    void setUp() {
        issuer = FakeIssuer.start();
        kid = issuer.publishNewKey();
        decoder = decoderFor(issuer.issuer());
    }

    @AfterEach
    void tearDown() {
        issuer.close();
    }

    private KidJwtDecoder decoderFor(String issuerUri) {
        Clock clock = new Clock() {
            @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };
        IssuerJwkProvider keys = new IssuerJwkProvider(issuerUri, 10, Duration.ofHours(1), REFRESHES_PER_MINUTE, TIMEOUT);
        return new KidJwtDecoder(issuerUri, List.of("service-producer"), keys, Duration.ofSeconds(60), clock);
    }

    @Test
    void validTokenBecomesSpringJwt() {
        Jwt jwt = decoder.decode(issuer.token(kid, "service-consumer", "service-producer", "greetings.read"));

        assertThat(jwt.getHeaders()).containsEntry("kid", kid).containsEntry("alg", "RS256");
        assertThat(jwt.getClaimAsString("azp")).isEqualTo("service-consumer");
        assertThat(jwt.getClaimAsString("scope")).isEqualTo("greetings.read");
        assertThat(jwt.getAudience()).containsExactly("service-producer");
        assertThat(jwt.getIssuer().toString()).isEqualTo(issuer.issuer());
        assertThat(jwt.getExpiresAt()).isAfter(jwt.getIssuedAt());
    }

    @Test
    void jwksIsDownloadedOnceAndCached() {
        decoder.decode(issuer.token(kid, "a", "service-producer", "greetings.read"));
        decoder.decode(issuer.token(kid, "b", "service-producer", "greetings.read"));

        assertThat(issuer.jwksRequests()).isEqualTo(1);
    }

    @Test
    void rotatedKeyIsPickedUpByRefetchingJwks() {
        decoder.decode(issuer.token(kid, "a", "service-producer", "greetings.read"));
        String rotated = issuer.publishNewKey();

        Jwt jwt = decoder.decode(issuer.token(rotated, "a", "service-producer", "greetings.read"));

        assertThat(jwt.getHeaders()).containsEntry("kid", rotated);
        assertThat(issuer.jwksRequests()).isEqualTo(2);
    }

    @Test
    void keyRemovedFromTheJwksIsRejectedOnceTheCacheTtlHasPassed() throws InterruptedException {
        Duration cacheTtl = Duration.ofMillis(500);
        KidJwtDecoder shortTtl = new KidJwtDecoder(issuer.issuer(), List.of("service-producer"),
                new IssuerJwkProvider(issuer.issuer(), 10, cacheTtl, 10, TIMEOUT), Duration.ofSeconds(60), Clock.systemUTC());
        String token = issuer.token(kid, "a", "service-producer", "greetings.read");
        assertThat(shortTtl.decode(token)).isNotNull();

        issuer.unpublish(kid);   // e.g. an administrator disabled a leaked signing key
        issuer.publishNewKey();
        Thread.sleep(cacheTtl.plusMillis(100));

        assertThatThrownBy(() -> shortTtl.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("No signing key with kid");
    }

    @Test
    void refreshLimitIsPerMinuteAndNotOneRefillPerMinute() throws InterruptedException {
        // 60 a minute = one more download allowed every second
        KidJwtDecoder sixtyPerMinute = new KidJwtDecoder(issuer.issuer(), List.of("service-producer"),
                new IssuerJwkProvider(issuer.issuer(), 10, Duration.ofHours(1), 60, TIMEOUT), Duration.ofSeconds(60), Clock.systemUTC());
        KeyPair attacker = FakeIssuer.unpublishedKey();
        for (int i = 0; i < 100; i++) {
            String forged = issuer.sign("made-up-" + i, attacker, b -> b.withAudience("service-producer"));
            assertThatThrownBy(() -> sixtyPerMinute.decode(forged)).isInstanceOf(BadJwtException.class);
        }

        Thread.sleep(1_100);

        assertThat(sixtyPerMinute.decode(issuer.token(kid, "a", "service-producer", "greetings.read"))).isNotNull();
    }

    @Test
    void unknownKidsDoNotHammerTheJwksEndpoint() {
        for (int i = 0; i < 30; i++) {
            String forged = issuer.sign("made-up-" + i, FakeIssuer.unpublishedKey(), b -> b.withAudience("service-producer"));
            assertThatThrownBy(() -> decoder.decode(forged))
                    .isInstanceOf(BadJwtException.class)
                    .hasMessageContaining("No signing key with kid 'made-up-");
        }
        // jwks-rsa's token bucket (REFRESHES_PER_MINUTE, refilled over the minute) lets a handful of
        // downloads through; every other unknown kid fails fast without contacting the issuer
        assertThat(issuer.jwksRequests()).isLessThanOrEqualTo((int) REFRESHES_PER_MINUTE + 1);
    }

    @Test
    void publishedKidWithWrongPrivateKeyFailsSignatureCheck() {
        String forged = issuer.sign(kid, FakeIssuer.unpublishedKey(), b -> b.withAudience("service-producer"));

        assertThatThrownBy(() -> decoder.decode(forged))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("Signature");
    }

    @Test
    void tokenWithoutKidIsRejected() {
        var pair = issuer.keyPair(kid);
        String noKid = JWT.create().withIssuer(issuer.issuer()).withAudience("service-producer")
                .withExpiresAt(Instant.now().plusSeconds(60))
                .sign(Algorithm.RSA256((RSAPublicKey) pair.getPublic(), (RSAPrivateKey) pair.getPrivate()));

        assertThatThrownBy(() -> decoder.decode(noKid))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("no kid");
    }

    @Test
    void hmacTokenSignedWithThePublicKeyIsRejected() {
        // Classic algorithm confusion: HS256 with the RSA public key bytes as the shared secret
        String confused = JWT.create().withKeyId(kid).withIssuer(issuer.issuer()).withAudience("service-producer")
                .withExpiresAt(Instant.now().plusSeconds(60))
                .sign(Algorithm.HMAC256(issuer.keyPair(kid).getPublic().getEncoded()));

        assertThatThrownBy(() -> decoder.decode(confused))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("HS256");
    }

    @Test
    void unsignedTokenIsRejected() {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(("{\"alg\":\"none\",\"kid\":\"" + kid + "\"}").getBytes());
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"iss\":\"" + issuer.issuer() + "\",\"aud\":\"service-producer\",\"exp\":4102444800}").getBytes());

        assertThatThrownBy(() -> decoder.decode(header + "." + body + "."))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("alg none");
    }

    @Test
    void malformedTokenIsRejected() {
        assertThatThrownBy(() -> decoder.decode("not-a-jwt"))
                .isInstanceOf(BadJwtException.class)
                .hasMessageStartingWith("Malformed token");
    }

    @Test
    void wrongAudienceIsRejected() {
        assertThatThrownBy(() -> decoder.decode(issuer.token(kid, "a", "service-consumer", "hello.read")))
                .isInstanceOf(BadJwtException.class)
                .hasMessage("The aud claim is not valid");
    }

    @Test
    void wrongIssuerIsRejected() {
        String token = issuer.token(kid, b -> b.withIssuer("http://evil.example/realms/mtls-demo").withAudience("service-producer"));

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("iss");
    }

    @Test
    void expiredTokenIsRejectedAfterClockSkew() {
        String token = issuer.token(kid, "a", "service-producer", "greetings.read");   // exp = now + 300 s

        now.set(now.get().plusSeconds(300 + 30));
        assertThat(decoder.decode(token)).isNotNull();   // within 60 s skew

        now.set(now.get().plusSeconds(60));
        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageStartingWith("Jwt expired at");
    }

    @Test
    void tokenWithoutExpIsRejected() {
        var pair = issuer.keyPair(kid);
        String token = JWT.create().withKeyId(kid).withIssuer(issuer.issuer()).withAudience("service-producer")
                .sign(Algorithm.RSA256((RSAPublicKey) pair.getPublic(), (RSAPrivateKey) pair.getPrivate()));

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("exp");
    }

    @Test
    void encryptionKeyIsNeverUsedForSignatures() {
        // FakeIssuer, like Keycloak, also publishes an RSA-OAEP key with use=enc
        String encKid = issuer.encryptionKid();
        String token = issuer.sign(encKid, FakeIssuer.unpublishedKey(), b -> b.withAudience("service-producer"));

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("not a signing key");
    }

    @Test
    void unreachableIssuerIsAServerSideError() {
        String token = issuer.token(kid, "a", "service-producer", "greetings.read");
        KidJwtDecoder offline = decoderFor("http://127.0.0.1:1/realms/mtls-demo");

        assertThatThrownBy(() -> offline.decode(token))
                .isInstanceOf(JwtException.class)
                .isNotInstanceOf(BadJwtException.class)
                .hasMessageContaining("Unable to download");
    }

    @Test
    void issuerThatAcceptsTheConnectionButNeverAnswersTimesOut() throws Exception {
        String token = issuer.token(kid, "a", "service-producer", "greetings.read");
        try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            KidJwtDecoder stalled = KidJwtDecoder.forIssuer(
                    "http://127.0.0.1:" + silent.getLocalPort() + "/realms/mtls-demo", List.of("service-producer"));

            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThatThrownBy(() -> stalled.decode(token))
                    .isInstanceOf(JwtException.class)
                    .isNotInstanceOf(BadJwtException.class));
        }
    }

    @Test
    void decoderWithoutAnAudienceIsRefused() {
        // an empty audience list would silently accept tokens issued for any other API
        assertThatThrownBy(() -> KidJwtDecoder.forIssuer(issuer.issuer(), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("audience");
    }

    @Test
    void certificateBoundTokenPassesTheExtraValidatorOnItsCertificate() throws Exception {
        X509Certificate client;
        try (var pem = getClass().getResourceAsStream("/certs/service-consumer.crt")) {
            client = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(pem);
        }
        String x5t = CertificateBoundTokenValidator.thumbprint(client);
        decoder.setJwtValidator(new CertificateBoundTokenValidator(() -> client, true));

        // the validator sees the converted Spring Jwt: cnf is a JSON object, i.e. a Map
        Jwt jwt = decoder.decode(issuer.boundToken(kid, "service-consumer", "service-producer", "greetings.read", x5t));
        assertThat(jwt.getClaimAsMap("cnf")).containsEntry("x5t#S256", x5t);
    }

    @Test
    void extraValidatorFailureIsABadJwtWithItsDescription() {
        decoder.setJwtValidator(new CertificateBoundTokenValidator(() -> null, true));

        assertThatThrownBy(() -> decoder.decode(issuer.token(kid, "a", "service-producer", "greetings.read")))
                .isInstanceOf(JwtValidationException.class)
                .isInstanceOf(BadJwtException.class)
                .hasMessage("Access token is not certificate-bound (no cnf claim); this resource accepts only RFC 8705 tokens");
    }

    @Test
    void extraValidatorRunsOnlyAfterTheSignatureIsVerified() {
        decoder.setJwtValidator(jwt -> {
            throw new AssertionError("validator must not see a token with a bad signature");
        });
        String forged = issuer.sign(kid, FakeIssuer.unpublishedKey(), b -> b.withAudience("service-producer"));

        assertThatThrownBy(() -> decoder.decode(forged))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("Signature");
    }
}
