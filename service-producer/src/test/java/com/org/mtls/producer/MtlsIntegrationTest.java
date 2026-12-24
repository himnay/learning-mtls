package com.org.mtls.producer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.org.mtls.jwt.CertificateBoundTokenValidator;
import com.org.mtls.jwt.testing.FakeIssuer;
import com.org.mtls.producer.dto.Greeting;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.restclient.autoconfigure.RestClientSsl;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.core.ParameterizedTypeReference;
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
 * Like Keycloak for a client that fetched its token over mTLS, the fake issuer binds tokens to the
 * caller's certificate (RFC 8705: {@code cnf.x5t#S256}); the producer accepts only those.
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

    @Autowired
    private SslBundles sslBundles;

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
        String token = ISSUER.boundToken(KID, "untrusted-client", "service-producer", "profile", thumbprint("allowed-client"));
        assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.FORBIDDEN);
    }

    @Test
    void unboundBearerTokenIsUnauthorized() {
        // signature, iss, aud and scope are all fine: only the RFC 8705 binding (cnf claim) is missing
        String token = ISSUER.token(KID, "service-consumer", "service-producer", "greetings.read");

        HttpClientErrorException ex = assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
        assertThat(ex.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
                .contains("error=\"invalid_token\"", "not certificate-bound",
                        "resource_metadata=\"https://localhost:" + port + "/.well-known/oauth-protected-resource\"");
    }

    @Test
    void tokenBoundToAnotherCertificateIsUnauthorized() {
        // a stolen token: issued to the holder of service-unknown's key, replayed over service-consumer's connection
        String token = ISSUER.boundToken(KID, "service-consumer", "service-producer", "greetings.read", thumbprint("unknown-client"));

        HttpClientErrorException ex = assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
        assertThat(ex.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
                .contains("error=\"invalid_token\"", "does not match the cnf claim");
    }

    @Test
    void protectedResourceMetadataAdvertisesCertificateBoundTokens() {
        Map<String, Object> metadata = client("allowed-client")
                .get()
                .uri("/.well-known/oauth-protected-resource")
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});

        assertThat(metadata)
                .containsEntry("resource", "https://localhost:" + port)
                .containsEntry("authorization_servers", List.of(ISSUER.issuer()))
                .containsEntry("scopes_supported", List.of("greetings.read"))
                .containsEntry("bearer_methods_supported", List.of("header"))
                .containsEntry("tls_client_certificate_bound_access_tokens", true);
    }

    @Test
    void tokenForAnotherAudienceIsUnauthorized() {
        // bound to the right certificate, so the audience is the only thing wrong with it
        String token = ISSUER.boundToken(KID, "insomnia-client", "service-consumer", "greetings.read", thumbprint("allowed-client"));

        HttpClientErrorException ex = assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
        assertThat(ex.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE)).contains("aud claim is not valid");
    }

    @Test
    void tokenWithUnknownKidIsUnauthorized() {
        String token = ISSUER.sign("not-in-jwks", FakeIssuer.unpublishedKey(),
                b -> b.withClaim("scope", "greetings.read").withAudience("service-producer"));

        HttpClientErrorException ex = assertStatus(greeting("allowed-client", "/api/v1/greetings/mtls", token), HttpStatus.UNAUTHORIZED);
        assertThat(ex.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE)).contains("No signing key with kid");
    }

    @Test
    void healthNeedsNeitherTokenNorAllowListedCn() {
        assertThat(client("unknown-client").get().uri("/actuator/health").retrieve().toBodilessEntity().getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    void handshakeFailsWithoutClientCertificate() {
        // same URL, same truststore: only the client certificate makes the difference
        assertThat(client("allowed-client").get().uri("/actuator/health").retrieve().toBodilessEntity().getStatusCode())
                .isEqualTo(HttpStatus.OK);
        assertThatThrownBy(() -> client("no-client-cert").get().uri("/actuator/health").retrieve().toBodilessEntity())
                .isInstanceOf(ResourceAccessException.class);
    }

    /** What Keycloak issues to service-consumer over mTLS: bound to the certificate the test presents as allowed-client. */
    private String validToken() {
        return ISSUER.boundToken(KID, "service-consumer", "service-producer", "greetings.read", thumbprint("allowed-client"));
    }

    /** RFC 8705 x5t#S256 of the client certificate in the bundle's keystore. */
    private String thumbprint(String bundle) {
        KeyStore keyStore = sslBundles.getBundle(bundle).getStores().getKeyStore();
        try {
            String alias = Collections.list(keyStore.aliases()).stream()
                    .filter(a -> isKeyEntry(keyStore, a))
                    .findFirst()
                    .orElseThrow();
            return CertificateBoundTokenValidator.thumbprint((X509Certificate) keyStore.getCertificate(alias));
        } catch (KeyStoreException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean isKeyEntry(KeyStore keyStore, String alias) {
        try {
            return keyStore.isKeyEntry(alias);
        } catch (KeyStoreException e) {
            throw new IllegalStateException(e);
        }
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

    private static HttpClientErrorException assertStatus(Runnable call, HttpStatus expected) {
        try {
            call.run();
        } catch (HttpClientErrorException ex) {
            assertThat(ex.getStatusCode()).isEqualTo(expected);
            return ex;
        }
        throw new AssertionError("Expected HTTP " + expected + ", but the call succeeded");
    }

    private RestClient client(String bundle) {
        return builder.clone()
                .baseUrl("https://localhost:" + port)
                .apply(ssl.fromBundle(bundle))
                .build();
    }
}
