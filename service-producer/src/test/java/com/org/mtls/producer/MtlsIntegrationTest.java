package com.org.mtls.producer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.org.mtls.jwt.testing.FakeIssuer;
import com.org.mtls.producer.dto.Greeting;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.restclient.autoconfigure.RestClientSsl;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

/**
 * Boots service-producer on a random HTTPS port against a Testcontainers PostgreSQL (schema
 * applied by Flyway) and exercises the handshake with different client identities, then the
 * OAuth 2.0 layer: {@link FakeIssuer} plays Keycloak (discovery document + JWKS) and signs the
 * tokens, so the real {@code KidJwtDecoder} (Auth0 java-jwt + jwks-rsa) looks up each token's kid over HTTP.
 * Client keystores come from {@code src/test/resources/ssl}; requires a Docker daemon.
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(
        webEnvironment = WebEnvironment.RANDOM_PORT,
        properties = {
            "jasypt.encryptor.password=mtls-demo-master-key",
            "spring.ssl.bundle.jks.allowed-client.keystore.location=classpath:ssl/service-consumer-keystore.p12",
            "spring.ssl.bundle.jks.allowed-client.keystore.password=changeit",
            "spring.ssl.bundle.jks.allowed-client.keystore.type=PKCS12",
            "spring.ssl.bundle.jks.allowed-client.truststore.location=classpath:ssl/truststore.p12",
            "spring.ssl.bundle.jks.allowed-client.truststore.password=changeit",
            "spring.ssl.bundle.jks.allowed-client.truststore.type=PKCS12",
            "spring.ssl.bundle.jks.unknown-client.keystore.location=classpath:ssl/service-unknown-keystore.p12",
            "spring.ssl.bundle.jks.unknown-client.keystore.password=changeit",
            "spring.ssl.bundle.jks.unknown-client.keystore.type=PKCS12",
            "spring.ssl.bundle.jks.unknown-client.truststore.location=classpath:ssl/truststore.p12",
            "spring.ssl.bundle.jks.unknown-client.truststore.password=changeit",
            "spring.ssl.bundle.jks.unknown-client.truststore.type=PKCS12",
            "spring.ssl.bundle.jks.no-client-cert.truststore.location=classpath:ssl/truststore.p12",
            "spring.ssl.bundle.jks.no-client-cert.truststore.password=changeit",
            "spring.ssl.bundle.jks.no-client-cert.truststore.type=PKCS12"
        })
class MtlsIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private RestClient.Builder builder;

    @Autowired
    private RestClientSsl ssl;

    private static final FakeIssuer ISSUER = FakeIssuer.start();
    private static final String KID = ISSUER.publishNewKey();

    @DynamicPropertySource
    static void oauthIssuer(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", ISSUER::issuer);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    void allowListedClientReceivesGreetingFromDatabase() {
        Greeting greeting = client("allowed-client")
                .get()
                .uri("/api/v1/greetings/{name}?lang={lang}", "mtls", "fr")
                .header(HttpHeaders.AUTHORIZATION, bearer(validToken()))
                .retrieve()
                .body(Greeting.class);

        assertThat(greeting).isNotNull();
        assertThat(greeting.message()).isEqualTo("Bonjour, mtls !");
        assertThat(greeting.language()).isEqualTo("fr");
        assertThat(greeting.callerCn()).isEqualTo("service-consumer");
        assertThat(greeting.callerClientId()).isEqualTo("service-consumer");
    }

    @Test
    void unknownLanguageIsNotFound() {
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls?lang=xx", validToken()), HttpStatus.NOT_FOUND);
    }

    @Test
    void trustedButNotAllowListedClientIsForbidden() {
        // valid token, wrong certificate: the CN check runs before the token is looked at
        assertStatus(greeting("unknown-client", "/api/v1/greetings/mtls", validToken()), HttpStatus.FORBIDDEN);
    }

    @Test
    void missingAccessTokenIsUnauthorized() {
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", null), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithoutGreetingsScopeIsForbidden() {
        String token = ISSUER.token(KID, "untrusted-client", "service-producer", "profile");
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.FORBIDDEN);
    }

    @Test
    void tokenForAnotherAudienceIsUnauthorized() {
        String token = ISSUER.token(KID, "insomnia-client", "service-consumer", "greetings.read");
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithUnknownKidIsUnauthorized() {
        String token = ISSUER.sign("not-in-jwks", FakeIssuer.unpublishedKey(),
                b -> b.withClaim("scope", "greetings.read").withAudience("service-producer"));
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void healthNeedsNeitherTokenNorAllowListedCn() {
        assertThat(client("unknown-client").get().uri("/actuator/health").retrieve().toBodilessEntity().getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    void handshakeFailsWithoutClientCertificate() {
        assertThatThrownBy(() -> client("no-client-cert")
                        .get()
                        .uri("/api/v1/greetings/{name}", "mtls")
                        .retrieve()
                        .toBodilessEntity())
                .isInstanceOf(ResourceAccessException.class);
    }

    private String validToken() {
        return ISSUER.token(KID, "service-consumer", "service-producer", "greetings.read");
    }

    private static String bearer(String token) {
        return "Bearer " + token;
    }

    private Runnable greeting(String bundle, String uri, String token) {
        return () -> client(bundle)
                .get()
                .uri(uri)
                .headers(headers -> {
                    if (token != null) {
                        headers.setBearerAuth(token);
                    }
                })
                .retrieve()
                .toBodilessEntity();
    }

    private static void assertStatus(Runnable call, HttpStatus expected) {
        assertThatThrownBy(call::run)
                .isInstanceOfSatisfying(HttpClientErrorException.class,
                        ex -> assertThat(ex.getStatusCode()).isEqualTo(expected));
    }

    private RestClient client(String bundle) {
        return builder.clone()
                .baseUrl("https://localhost:" + port)
                .apply(ssl.fromBundle(bundle))
                .build();
    }
}
