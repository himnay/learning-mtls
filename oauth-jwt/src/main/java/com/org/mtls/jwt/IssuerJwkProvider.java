package com.org.mtls.jwt;

import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.JwkProviderBuilder;
import com.auth0.jwk.NetworkException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.client.JdkClientHttpRequestFactory;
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
 *       cannot become a flood of requests to Keycloak;</li>
 *   <li>after {@code cacheTtl} everything is dropped and starts again at step 1, so a key the issuer has
 *       removed stops working.</li>
 * </ol>
 */
public class IssuerJwkProvider implements JwkProvider {

    private static final ParameterizedTypeReference<Map<String, Object>> JSON_OBJECT = new ParameterizedTypeReference<>() {};

    private final String issuer;
    private final long cacheSize;
    private final Duration cacheTtl;
    private final long refreshesPerMinute;
    private final Duration timeout;
    private final RestClient restClient;
    private volatile Keys keys;

    /**
     * jwks-rsa's provider for the discovered JWKS, and when to replace it. Replacing the whole provider is
     * deliberate: jwks-rsa 0.24.2 expires its cache entries, but behind them {@code UrlJwkProvider} keeps the
     * last downloaded JWKS for good and would answer from that copy without asking the issuer.
     */
    private record Keys(JwkProvider provider, long expiresAtNanos) {

        boolean expired() {
            return System.nanoTime() - expiresAtNanos >= 0;
        }
    }

    /**
     * @param cacheSize          keys kept in memory
     * @param cacheTtl           how long a key is trusted without asking the issuer again
     * @param refreshesPerMinute JWKS downloads allowed at once, and again spread over each following minute
     *                           (cache misses beyond that fail fast)
     * @param timeout            connect and read timeout of the discovery and JWKS downloads
     */
    public IssuerJwkProvider(String issuer, long cacheSize, Duration cacheTtl, long refreshesPerMinute, Duration timeout) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.cacheSize = cacheSize;
        this.cacheTtl = cacheTtl;
        this.refreshesPerMinute = refreshesPerMinute;
        this.timeout = timeout;
        this.restClient = restClient(timeout);
    }

    @Override
    public Jwk get(String kid) throws JwkException {
        return currentProvider().get(kid);
    }

    private JwkProvider currentProvider() throws NetworkException {
        Keys current = keys;
        if (current == null || current.expired()) {
            synchronized (this) {
                current = keys;
                if (current == null || current.expired()) {
                    current = new Keys(jwksProvider(discoverJwksUri()), System.nanoTime() + cacheTtl.toNanos());
                    keys = current;
                }
            }
        }
        return current.provider();
    }

    private JwkProvider jwksProvider(URL jwksUri) {
        int timeoutMillis = Math.toIntExact(timeout.toMillis());
        return new JwkProviderBuilder(jwksUri)
                .cached(cacheSize, cacheTtl)
                // bucket size, then the time until one more download is allowed (not the number per minute)
                .rateLimited(refreshesPerMinute, 60_000 / refreshesPerMinute, TimeUnit.MILLISECONDS)
                .timeouts(timeoutMillis, timeoutMillis)
                .build();
    }

    private URL discoverJwksUri() throws NetworkException {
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
        if (!(metadata.get("jwks_uri") instanceof String jwksUri)) {
            throw new NetworkException("OpenID configuration at " + location + " has no jwks_uri", null);
        }
        try {
            return URI.create(jwksUri).toURL();
        } catch (IllegalArgumentException | MalformedURLException e) {
            throw new NetworkException("OpenID configuration at " + location + " has a bad jwks_uri: " + jwksUri, e);
        }
    }

    /** Built once: every JDK HttpClient has its own thread and sockets, too costly for one per failed call. */
    private static RestClient restClient(Duration timeout) {
        var requestFactory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(timeout).build());
        requestFactory.setReadTimeout(timeout);
        return RestClient.builder().requestFactory(requestFactory).build();
    }
}
