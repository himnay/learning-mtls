package com.org.mtls.consumer.config;

import feign.Client;
import feign.Request;
import feign.RequestInterceptor;
import feign.http2client.Http2Client;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.boot.http.client.JdkHttpClientBuilder;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;

/**
 * Feign configuration of {@code ProducerClient} only. Deliberately not a {@code @Configuration}: its
 * beans live in that client's own Feign context, not in the application context.
 */
public class ProducerFeignConfiguration {

    /**
     * JDK HttpClient bound to the configured SSL bundle: the bundle's keystore supplies the client
     * certificate presented during the handshake, and its truststore validates the producer's
     * server certificate (hostname verification stays on). Only the connect timeout is set here —
     * the JDK HttpClient has no client-wide read timeout.
     *
     * <p>Redirects are not followed: the producer sends none, and following one could leave mTLS altogether.
     * A redirect to {@code http://} would let an unauthenticated server answer in the producer's place.
     */
    @Bean
    Client producerFeignClient(SslBundles sslBundles, ProducerClientProperties properties) {
        HttpClientSettings settings = HttpClientSettings.ofSslBundle(sslBundles.getBundle(properties.sslBundle()))
                .withConnectTimeout(properties.timeout())
                .withRedirects(HttpRedirects.DONT_FOLLOW);

        return new Http2Client(new JdkHttpClientBuilder().build(settings));
    }

    /**
     * Feign passes these to every call; the read timeout becomes the JDK request timeout. Connect timeout and
     * redirects repeat the client's own settings: if they differ, Feign's Http2Client silently replaces the
     * client above with a copy built from these options.
     */
    @Bean
    Request.Options producerFeignOptions(ProducerClientProperties properties) {
        return new Request.Options(properties.timeout(), properties.timeout(), false);
    }

    /**
     * Adds {@code Authorization: Bearer <token>} to every call. The token comes from Keycloak's mTLS token
     * endpoint (client credentials grant, {@code service-consumer} authenticated by its certificate, scope
     * {@code greetings.read}) and is cached by the manager until shortly before it expires.
     * So each request to the producer carries two credentials: the client certificate on the TLS
     * connection and this access token in the HTTP request — and the token names the certificate
     * ({@code cnf.x5t#S256}, RFC 8705), so it only works on a connection made with that certificate.
     */
    @Bean
    RequestInterceptor producerBearerTokenInterceptor(
            OAuth2AuthorizedClientManager authorizedClientManager, ProducerClientProperties properties) {
        OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
                .withClientRegistrationId(properties.oauth2RegistrationId())
                .principal(properties.oauth2RegistrationId())   // no end user: the client acts for itself
                .build();

        return template -> {
            OAuth2AuthorizedClient authorized = authorizedClientManager.authorize(authorizeRequest);
            if (authorized == null) {
                throw new IllegalStateException("No access token for registration " + properties.oauth2RegistrationId());
            }
            template.header(HttpHeaders.AUTHORIZATION, "Bearer " + authorized.getAccessToken().getTokenValue());
        };
    }
}
