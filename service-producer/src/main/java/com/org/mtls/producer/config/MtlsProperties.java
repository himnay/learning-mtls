package com.org.mtls.producer.config;

import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Authorization rules applied after the TLS handshake has already validated the client
 * certificate chain against the truststore.
 *
 * @param allowedClientCns               Common Names of client certificates allowed to call the API
 * @param requireCertificateBoundTokens  accept only access tokens bound to the client certificate of the
 *                                       connection (RFC 8705 section 3, {@code cnf.x5t#S256}); {@code false}
 *                                       also accepts plain bearer tokens, but still checks tokens that are bound
 */
@ConfigurationProperties(prefix = "mtls")
public record MtlsProperties(Set<String> allowedClientCns, @DefaultValue("true") boolean requireCertificateBoundTokens) {

    public MtlsProperties {
        allowedClientCns = allowedClientCns == null ? Set.of() : Set.copyOf(allowedClientCns);
    }
}
