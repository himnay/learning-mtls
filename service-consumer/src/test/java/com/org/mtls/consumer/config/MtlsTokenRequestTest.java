package com.org.mtls.consumer.config;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.org.mtls.consumer.client.ProducerClient;
import com.org.mtls.consumer.dto.Greeting;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import feign.FeignException;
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
import java.util.concurrent.atomic.AtomicInteger;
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
 * RFC 8705 on the client side: the whole consumer context against one JDK {@link HttpsServer} that requires a
 * client certificate and plays both Keycloak's mTLS token endpoint and service-producer. Checks that the token
 * request authenticates with {@code tls_client_auth} and nothing else, and that the Feign call then presents
 * the same certificate together with that token.
 */
@SpringBootTest
class MtlsTokenRequestTest {

    private static final FakeMtlsServer SERVER = FakeMtlsServer.start();

    @DynamicPropertySource
    static void fakeKeycloakAndProducer(DynamicPropertyRegistry registry) {
        registry.add("oauth.mtls-token-uri", () -> SERVER.url() + "/token");
        registry.add("clients.producer.base-url", SERVER::url);
    }

    @AfterAll
    static void stopServer() {
        SERVER.stop();
    }

    @Autowired
    private OAuth2AuthorizedClientManager authorizedClientManager;

    @Autowired
    private ProducerClient producerClient;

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
        assertThat(authorized.getAccessToken().getTokenValue()).isEqualTo(FakeMtlsServer.ACCESS_TOKEN);

        TokenRequest request = SERVER.lastTokenRequest();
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

    @Test
    void producerCallPresentsTheSameCertificateAndTheTokenBoundToIt() throws GeneralSecurityException {
        Greeting greeting = producerClient.fetchGreeting("mtls", "en");

        assertThat(greeting.message()).isEqualTo("Hello, mtls!");
        ProducerRequest request = SERVER.lastProducerRequest();
        assertThat(request.clientCertificate()).isEqualTo(certificateOf(properties.sslBundle()));
        assertThat(request.authorization()).isEqualTo("Bearer " + FakeMtlsServer.ACCESS_TOKEN);
    }

    @Test
    void redirectFromTheProducerIsNotFollowed() throws IOException {
        // following it would let a plain-HTTP server answer in the producer's place
        AtomicInteger plainHttpRequests = new AtomicInteger();
        HttpServer elsewhere = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        elsewhere.createContext("/", exchange -> {
            plainHttpRequests.incrementAndGet();
            FakeMtlsServer.respondJson(exchange, 200, "{}");
        });
        elsewhere.start();
        try {
            SERVER.redirectProducerCallsTo("http://127.0.0.1:" + elsewhere.getAddress().getPort() + "/");

            assertThatThrownBy(() -> producerClient.fetchGreeting("mtls", "en"))
                    .isInstanceOfSatisfying(FeignException.class, e -> assertThat(e.status()).isEqualTo(302));
            assertThat(plainHttpRequests).hasValue(0);
        } finally {
            SERVER.redirectProducerCallsTo(null);
            elsewhere.stop(0);
        }
    }

    private X509Certificate certificateOf(String bundle) throws GeneralSecurityException {
        KeyStore keyStore = sslBundles.getBundle(bundle).getStores().getKeyStore();
        String alias = sslBundles.getBundle(bundle).getKey().getAlias();
        return (X509Certificate) keyStore.getCertificate(alias);
    }

    record TokenRequest(X509Certificate clientCertificate, Map<String, String> form, String authorization) {}

    record ProducerRequest(X509Certificate clientCertificate, String authorization) {}

    /** Keycloak's :8543 and the producer's :8443 in miniature: HTTPS that requires a client certificate. */
    private static final class FakeMtlsServer {

        static final String ACCESS_TOKEN = "token-bound-to-the-client-certificate";

        private final HttpsServer server;
        private final AtomicReference<TokenRequest> lastTokenRequest = new AtomicReference<>();
        private final AtomicReference<ProducerRequest> lastProducerRequest = new AtomicReference<>();
        private volatile String redirectTarget;

        private FakeMtlsServer(HttpsServer server) {
            this.server = server;
        }

        static FakeMtlsServer start() {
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
                FakeMtlsServer fake = new FakeMtlsServer(server);
                server.createContext("/token", fake::token);
                server.createContext("/api/v1/greetings/", fake::greeting);
                server.start();
                return fake;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        String url() {
            return "https://127.0.0.1:" + server.getAddress().getPort();
        }

        TokenRequest lastTokenRequest() {
            return lastTokenRequest.get();
        }

        ProducerRequest lastProducerRequest() {
            return lastProducerRequest.get();
        }

        /** Answer producer calls with a 302 to this URL; {@code null}: with a greeting. */
        void redirectProducerCallsTo(String url) {
            redirectTarget = url;
        }

        void stop() {
            server.stop(0);
        }

        private void token(HttpExchange exchange) throws IOException {
            String body = new String(exchange.getRequestBody().readAllBytes(), UTF_8);
            lastTokenRequest.set(new TokenRequest(clientCertificate(exchange), form(body), authorization(exchange)));
            respondJson(exchange, 200, "{\"access_token\":\"" + ACCESS_TOKEN + "\",\"token_type\":\"Bearer\","
                    + "\"expires_in\":300,\"scope\":\"greetings.read\"}");
        }

        private void greeting(HttpExchange exchange) throws IOException {
            lastProducerRequest.set(new ProducerRequest(clientCertificate(exchange), authorization(exchange)));
            if (redirectTarget != null) {
                exchange.getResponseHeaders().set("Location", redirectTarget);
                respondJson(exchange, 302, "{}");
                return;
            }
            respondJson(exchange, 200, "{\"message\":\"Hello, mtls!\",\"language\":\"en\"}");
        }

        private static X509Certificate clientCertificate(HttpExchange exchange) throws IOException {
            return (X509Certificate) ((HttpsExchange) exchange).getSSLSession().getPeerCertificates()[0];
        }

        private static String authorization(HttpExchange exchange) {
            return exchange.getRequestHeaders().getFirst("Authorization");
        }

        static void respondJson(HttpExchange exchange, int status, String json) throws IOException {
            try (exchange) {
                byte[] body = json.getBytes(UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, body.length);
                exchange.getResponseBody().write(body);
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
