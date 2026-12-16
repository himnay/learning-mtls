package com.org.mtls.jwt;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

/**
 * RFC 8705 section 3: a certificate-bound access token is accepted only on a mutual-TLS connection
 * authenticated with the certificate it was issued to.
 *
 * <p>Keycloak binds a token when the client fetched it over mTLS: the token then carries
 * <pre>{"cnf": {"x5t#S256": base64url(SHA-256(DER bytes of the client certificate))}}</pre>
 * This validator hashes the client certificate of the current request the same way and compares.
 * The TLS handshake already proved that the caller holds that certificate's private key
 * ({@code CertificateVerify}), so a copied token is useless without the key.
 *
 * <p>Every failure is {@code invalid_token}, which the resource server turns into {@code 401}:
 * <ul>
 *   <li>bound token, but the request has no client certificate (e.g. a one-way TLS endpoint);</li>
 *   <li>bound token, but the thumbprint of the presented certificate differs;</li>
 *   <li>{@code cnf} without {@code x5t#S256} (e.g. a DPoP {@code jkt}): a proof of possession this
 *       resource cannot check is not accepted as a plain bearer token;</li>
 *   <li>with {@code required}: a token without {@code cnf} at all, i.e. a plain bearer token.</li>
 * </ul>
 * Spring Security has the same check as a package-private class ({@code X509CertificateThumbprintValidator},
 * in the default validators of its Nimbus decoder). {@link KidJwtDecoder} replaces that decoder, so the
 * check is made explicit here, plus the {@code required} mode for resources that accept only bound tokens.
 */
public final class CertificateBoundTokenValidator implements OAuth2TokenValidator<Jwt> {

    public static final String CONFIRMATION_CLAIM = "cnf";
    public static final String X5T_S256 = "x5t#S256";
    private static final String X509_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";
    private static final String RFC_8705_SECTION_3 = "https://www.rfc-editor.org/rfc/rfc8705#section-3";

    private final Supplier<X509Certificate> clientCertificate;
    private final boolean required;

    /**
     * @param clientCertificate the leaf certificate the caller presented in the TLS handshake, or {@code null}
     * @param required          {@code true}: reject tokens without {@code cnf} (accept only certificate-bound tokens);
     *                          {@code false}: check the binding only when the token has one
     */
    public CertificateBoundTokenValidator(Supplier<X509Certificate> clientCertificate, boolean required) {
        this.clientCertificate = clientCertificate;
        this.required = required;
    }

    /**
     * Reads the client certificate of the HTTP request being handled. Tomcat puts the chain it verified
     * in the handshake into the request attribute {@code jakarta.servlet.request.X509Certificate};
     * Spring Boot's {@code RequestContextFilter} exposes the request before Spring Security runs.
     */
    public static CertificateBoundTokenValidator forCurrentRequest(boolean required) {
        return new CertificateBoundTokenValidator(CertificateBoundTokenValidator::currentRequestCertificate, required);
    }

    /** RFC 8705 section 3.1: base64url (no padding) of the SHA-256 hash of the DER-encoded certificate. */
    public static String thumbprint(X509Certificate certificate) {
        try {
            byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(sha256);
        } catch (NoSuchAlgorithmException | CertificateEncodingException e) {
            throw new IllegalStateException("Cannot compute the SHA-256 thumbprint of " + certificate.getSubjectX500Principal(), e);
        }
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        Object confirmation = jwt.getClaims().get(CONFIRMATION_CLAIM);
        if (confirmation == null) {
            return required
                    ? invalid("Access token is not certificate-bound (no cnf claim); this resource accepts only RFC 8705 tokens")
                    : OAuth2TokenValidatorResult.success();
        }
        if (!(confirmation instanceof Map<?, ?> cnf) || !(cnf.get(X5T_S256) instanceof String boundThumbprint)) {
            return invalid("The cnf claim has no x5t#S256 certificate thumbprint");
        }
        X509Certificate presented = clientCertificate.get();
        if (presented == null) {
            return invalid("Access token is certificate-bound, but the request has no client certificate");
        }
        // The thumbprint of a public certificate is not a secret: a plain comparison is fine
        if (!thumbprint(presented).equals(boundThumbprint)) {
            return invalid("x5t#S256 of the client certificate does not match the cnf claim of the access token");
        }
        return OAuth2TokenValidatorResult.success();
    }

    private static OAuth2TokenValidatorResult invalid(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, RFC_8705_SECTION_3));
    }

    private static X509Certificate currentRequestCertificate() {
        RequestAttributes request = RequestContextHolder.getRequestAttributes();
        if (request == null) {
            return null;
        }
        return request.getAttribute(X509_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST) instanceof X509Certificate[] chain && chain.length > 0
                ? chain[0]
                : null;
    }
}
