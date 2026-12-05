package com.org.mtls.jwt;

import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.JwkProviderBuilder;
import com.auth0.jwk.NetworkException;
import java.net.MalformedURLException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * jwks-rsa {@link JwkProvider} for an OpenID Connect issuer: {@code get(kid)} returns the issuer's
 * public key with that {@code kid}.
 *
 * <ol>
 *   <li>first call: read {@code <issuer>/.well-known/openid-configuration}, check its {@code issuer},
 *       take {@code jwks_uri} (for Keycloak {@code <issuer>/protocol/openid-connect/certs});</li>
 *   <li>jwks-rsa downloads that JWKS and caches each key by {@code kid};</li>
 *   <li>a {@code kid} not in the cache means the issuer may have rotated its keys: jwks-rsa downloads
 *       the JWKS again — but only as often as the rate limit allows, so a flood of made-up {@code kid}s
 *       cannot become a flood of requests to Keycloak.</li>
 * </ol>
 */
public class IssuerJwkProvider implements JwkProvider {

    private static final ParameterizedTypeReference<Map<String, Object>> JSON_OBJECT = new ParameterizedTypeReference<>() {};

    private final String issuer;
    private final RestClient restClient;
    private final Function<URI, JwkProvider> providerFactory;
    private volatile JwkProvider delegate;

    /**
     * @param cacheSize        keys kept in memory
     * @param cacheTtl         how long a key is trusted without asking the issuer again
     * @param refreshesPerMinute JWKS downloads allowed per minute (cache misses beyond that fail fast)
     */
    public IssuerJwkProvider(String issuer, RestClient restClient, long cacheSize, Duration cacheTtl, long refreshesPerMinute) {
        this(issuer, restClient, jwksUri -> new JwkProviderBuilder(toUrl(jwksUri))
                .cached(cacheSize, cacheTtl)
                .rateLimited(refreshesPerMinute, 1, TimeUnit.MINUTES)
                .timeouts(5_000, 5_000)
                .build());
    }

    IssuerJwkProvider(String issuer, RestClient restClient, Function<URI, JwkProvider> providerFactory) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.restClient = Objects.requireNonNull(restClient, "restClient");
        this.providerFactory = Objects.requireNonNull(providerFactory, "providerFactory");
    }

    @Override
    public Jwk get(String kid) throws JwkException {
        return delegate().get(kid);
    }

    private JwkProvider delegate() throws NetworkException {
        JwkProvider provider = delegate;
        if (provider == null) {
            synchronized (this) {
                if (delegate == null) {
                    delegate = providerFactory.apply(discoverJwksUri());
                }
                provider = delegate;
            }
        }
        return provider;
    }

    private URI discoverJwksUri() throws NetworkException {
        String location = issuer.replaceAll("/+$", "") + "/.well-known/openid-configuration";
        Map<String, Object> metadata;
        try {
            metadata = restClient.get().uri(location).retrieve().body(JSON_OBJECT);
        } catch (RestClientException e) {
            throw new NetworkException("Unable to read OpenID configuration from " + location, e);
        }
        if (metadata == null || !issuer.equals(metadata.get("issuer"))) {
            throw new NetworkException("OpenID configuration at " + location + " is for issuer "
                    + (metadata == null ? null : metadata.get("issuer")) + ", expected " + issuer, null);
        }
        if (!(metadata.get("jwks_uri") instanceof String jwks)) {
            throw new NetworkException("OpenID configuration at " + location + " has no jwks_uri", null);
        }
        return URI.create(jwks);
    }

    private static java.net.URL toUrl(URI uri) {
        try {
            return uri.toURL();
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("Bad jwks_uri " + uri, e);
        }
    }
}
