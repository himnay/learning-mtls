package com.org.mtls.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class CertificateBoundTokenValidatorTest {

    /** {@code openssl x509 -in service-consumer.crt -outform DER | openssl dgst -sha256 -binary | basenc --base64url | tr -d =} */
    private static final String CONSUMER_X5T = "1jKQM3kutOrDaO9jSrISR1kK55MAekY_DqWtx-PsUy4";

    private static final X509Certificate CONSUMER = certificate("service-consumer.crt");
    private static final X509Certificate UNKNOWN = certificate("service-unknown.crt");

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void thumbprintIsBase64UrlSha256OfTheDerCertificateLikeOpenssl() {
        assertThat(CertificateBoundTokenValidator.thumbprint(CONSUMER)).isEqualTo(CONSUMER_X5T);
    }

    @Test
    void boundTokenOnTheConnectionOfItsCertificateIsValid() {
        var validator = new CertificateBoundTokenValidator(() -> CONSUMER, true);

        assertThat(validator.validate(jwt(boundTo(CONSUMER_X5T))).hasErrors()).isFalse();
    }

    @Test
    void boundTokenOnAnotherCertificatesConnectionIsRejected() {
        // a copied token: the thief has a trusted certificate, but not the one the token was issued for
        var validator = new CertificateBoundTokenValidator(() -> UNKNOWN, true);

        assertInvalidToken(validator.validate(jwt(boundTo(CONSUMER_X5T))), "does not match");
    }

    @Test
    void boundTokenWithoutClientCertificateIsRejected() {
        // e.g. a bound token replayed on a one-way TLS endpoint: nothing proves possession of the key
        var validator = new CertificateBoundTokenValidator(() -> null, false);

        assertInvalidToken(validator.validate(jwt(boundTo(CONSUMER_X5T))), "no client certificate");
    }

    @Test
    void unboundTokenIsRejectedWhenBindingIsRequired() {
        var validator = new CertificateBoundTokenValidator(() -> CONSUMER, true);

        assertInvalidToken(validator.validate(jwt(claims -> {})), "not certificate-bound");
    }

    @Test
    void unboundTokenPassesWhenBindingIsOptional() {
        var validator = new CertificateBoundTokenValidator(() -> null, false);

        assertThat(validator.validate(jwt(claims -> {})).hasErrors()).isFalse();
    }

    @Test
    void confirmationWithoutCertificateThumbprintIsRejected() {
        // cnf with only a DPoP key thumbprint (RFC 9449): a proof of possession this resource cannot check
        var validator = new CertificateBoundTokenValidator(() -> CONSUMER, false);

        assertInvalidToken(validator.validate(jwt(claims -> claims.put("cnf", Map.of("jkt", "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")))),
                "no x5t#S256");
        assertInvalidToken(validator.validate(jwt(claims -> claims.put("cnf", "not-an-object"))), "no x5t#S256");
    }

    @Test
    void forCurrentRequestReadsTheVerifiedChainTomcatPutOnTheRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[] {CONSUMER});
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        var validator = CertificateBoundTokenValidator.forCurrentRequest(true);

        assertThat(validator.validate(jwt(boundTo(CONSUMER_X5T))).hasErrors()).isFalse();
        assertInvalidToken(validator.validate(jwt(boundTo(CertificateBoundTokenValidator.thumbprint(UNKNOWN)))), "does not match");
    }

    @Test
    void forCurrentRequestWithoutRequestOrCertificateFindsNoCertificate() {
        var validator = CertificateBoundTokenValidator.forCurrentRequest(false);
        assertInvalidToken(validator.validate(jwt(boundTo(CONSUMER_X5T))), "no client certificate");

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        assertInvalidToken(validator.validate(jwt(boundTo(CONSUMER_X5T))), "no client certificate");
    }

    private static Consumer<Map<String, Object>> boundTo(String x5t) {
        return claims -> claims.put("cnf", Map.of("x5t#S256", x5t));
    }

    private static Jwt jwt(Consumer<Map<String, Object>> claims) {
        return Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .claim("azp", "service-consumer")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .claims(claims)
                .build();
    }

    private static void assertInvalidToken(OAuth2TokenValidatorResult result, String descriptionPart) {
        assertThat(result.hasErrors()).isTrue();
        OAuth2Error error = result.getErrors().iterator().next();
        assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_TOKEN);
        assertThat(error.getDescription()).contains(descriptionPart);
        assertThat(error.getUri()).isEqualTo("https://www.rfc-editor.org/rfc/rfc8705#section-3");
    }

    private static X509Certificate certificate(String name) {
        try (InputStream pem = CertificateBoundTokenValidatorTest.class.getResourceAsStream("/certs/" + name)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(pem);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (CertificateException e) {
            throw new IllegalStateException(e);
        }
    }
}
