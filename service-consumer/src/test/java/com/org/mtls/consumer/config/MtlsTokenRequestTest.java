package com.org.mtls.consumer.config;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * RFC 8705 on the client side: the whole consumer context, with a fake of Keycloak's mTLS token endpoint
 * (JDK {@link HttpsServer} that requires a client certificate). Checks that the token request authenticates
 * with {@code tls_client_auth} and nothing else, using the certificate of the SSL bundle the Feign client uses.
 */
@SpringBootTest
class MtlsTokenRequestTest {

    private static final FakeMtlsTokenEndpoint KEYCLOAK = FakeMtlsTokenEndpoint.start();

    @DynamicPropertySource
    static void mtlsTokenEndpoint(DynamicPropertyRegistry registry) {
        registry.add("oauth.mtls-token-uri", KEYCLOAK::tokenUri);
    }

    @AfterAll
    static void stopKeycloak() {
        KEYCLOAK.stop();
    }

    @Autowired
    private OAuth2AuthorizedClientManager authorizedClientManager;

    @Autowired
    private SslBundles sslBundles;

    @Autowired
    private ProducerClientProperties properties;

    @Test
    void tokenRequestAuthenticatesWithTheFeignBundlesCertificateAndNoSecret() throws GeneralSecurityException {
        OAuth2AuthorizedClient authorized = authorizedClientManager.authorize(OAuth2AuthorizeRequest
                .withClientRegistrationId("service-producer")
                .principal("service-producer")
                .build());

        assertThat(authorized).isNotNull();
        assertThat(authorized.getAccessToken().getTokenValue()).isEqualTo(FakeMtlsTokenEndpoint.ACCESS_TOKEN);

        TokenRequest request = KEYCLOAK.lastRequest();
        // the certificate Keycloak binds the token to is the one Feign presents to the producer
        assertThat(request.clientCertificate()).isEqualTo(certificateOf(properties.sslBundle()));
        assertThat(request.clientCertificate().getSubjectX500Principal().getName()).isEqualTo("O=com.org,CN=service-consumer");
        assertThat(request.form())
                .containsEntry("grant_type", "client_credentials")
                .containsEntry("client_id", "service-consumer")
                .containsEntry("scope", "greetings.read")
                .doesNotContainKeys("client_secret", "client_assertion");
        assertThat(request.authorization()).as("no client_secret_basic header").isNull();
    }

    private X509Certificate certificateOf(String bundle) throws GeneralSecurityException {
        KeyStore keyStore = sslBundles.getBundle(bundle).getStores().getKeyStore();
        String alias = sslBundles.getBundle(bundle).getKey().getAlias();
        return (X509Certificate) keyStore.getCertificate(alias);
    }

    record TokenRequest(X509Certificate clientCertificate, Map<String, String> form, String authorization) {}

    /** Keycloak's :8543 in miniature: HTTPS, a client certificate is required, every POST gets a token. */
    private static final class FakeMtlsTokenEndpoint {

        static final String ACCESS_TOKEN = "token-bound-to-the-client-certificate";

        private final HttpsServer server;
        private final AtomicReference<TokenRequest> lastRequest = new AtomicReference<>();

        private FakeMtlsTokenEndpoint(HttpsServer server) {
            this.server = server;
        }

        static FakeMtlsTokenEndpoint start() {
            try {
                // Server identity: the consumer's own keystore (SAN 127.0.0.1, serverAuth). Trust: the demo CA.
                SSLContext tls = SSLContext.getInstance("TLS");
                tls.init(keyManagers(), trustManagers(), null);
                HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                server.setHttpsConfigurator(new HttpsConfigurator(tls) {
                    @Override
                    public void configure(HttpsParameters params) {
                        SSLParameters ssl = getSSLContext().getDefaultSSLParameters();
                        ssl.setNeedClientAuth(true);   // like tls_client_auth with KC_HTTPS_CLIENT_AUTH, but stricter
                        params.setSSLParameters(ssl);
                    }
                });
                FakeMtlsTokenEndpoint endpoint = new FakeMtlsTokenEndpoint(server);
                server.createContext("/token", endpoint::token);
                server.start();
                return endpoint;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        String tokenUri() {
            return "https://127.0.0.1:" + server.getAddress().getPort() + "/token";
        }

        TokenRequest lastRequest() {
            return lastRequest.get();
        }

        void stop() {
            server.stop(0);
        }

        private void token(com.sun.net.httpserver.HttpExchange exchange) throws IOException {
            try (exchange) {
                var client = (X509Certificate) ((HttpsExchange) exchange).getSSLSession().getPeerCertificates()[0];
                String body = new String(exchange.getRequestBody().readAllBytes(), UTF_8);
                lastRequest.set(new TokenRequest(client, form(body), exchange.getRequestHeaders().getFirst("Authorization")));

                byte[] json = ("{\"access_token\":\"" + ACCESS_TOKEN + "\",\"token_type\":\"Bearer\","
                        + "\"expires_in\":300,\"scope\":\"greetings.read\"}").getBytes(UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, json.length);
                exchange.getResponseBody().write(json);
            }
        }

        private static Map<String, String> form(String body) {
            return Arrays.stream(body.split("&"))
                    .map(pair -> pair.split("=", 2))
                    .collect(Collectors.toMap(
                            kv -> URLDecoder.decode(kv[0], UTF_8),
                            kv -> kv.length > 1 ? URLDecoder.decode(kv[1], UTF_8) : ""));
        }

        private static javax.net.ssl.KeyManager[] keyManagers() throws GeneralSecurityException, IOException {
            KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            factory.init(load("ssl/service-consumer-keystore.p12"), "changeit".toCharArray());
            return factory.getKeyManagers();
        }

        private static javax.net.ssl.TrustManager[] trustManagers() throws GeneralSecurityException, IOException {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(load("ssl/truststore.p12"));
            return factory.getTrustManagers();
        }

        private static KeyStore load(String resource) throws GeneralSecurityException, IOException {
            try (InputStream in = MtlsTokenRequestTest.class.getClassLoader().getResourceAsStream(resource)) {
                KeyStore store = KeyStore.getInstance("PKCS12");
                store.load(in, "changeit".toCharArray());
                return store;
            }
        }
    }
}
