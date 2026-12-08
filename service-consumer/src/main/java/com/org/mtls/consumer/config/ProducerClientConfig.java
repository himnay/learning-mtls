package com.org.mtls.consumer.config;

import com.org.mtls.consumer.client.ProducerClient;
import java.time.Duration;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.cloud.openfeign.EnableFeignClients;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.DefaultOAuth2TokenRequestParametersConverter;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.web.client.RestClient;

/**
 * Registers the OpenFeign client for service-producer, plus the OAuth 2.0 machinery its requests use.
 * Kept off the application class so {@code @WebMvcTest} slices don't try to create Feign clients.
 */
@Configuration(proxyBeanMethods = false)
@EnableFeignClients(clients = ProducerClient.class)
public class ProducerClientConfig {

    /**
     * Client-credentials token source for calls made outside any user's HTTP request. The service
     * variant (not the request-scoped default) keeps tokens in the {@link OAuth2AuthorizedClientService},
     * reuses them until they are about to expire (60 s clock skew), then fetches a new one.
     *
     * <p>RFC 8705: the token request goes to Keycloak's mTLS token endpoint over the SSL bundle the Feign
     * client also uses. The certificate that authenticates this client to Keycloak ({@code tls_client_auth},
     * no secret) is therefore the one Keycloak binds the token to ({@code cnf.x5t#S256}) and the one the
     * producer sees in its own handshake. Another certificate on either hop, and the producer rejects the token.
     */
    @Bean
    OAuth2AuthorizedClientManager producerAuthorizedClientManager(
            ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientService authorizedClients,
            SslBundles sslBundles,
            ProducerClientProperties properties) {
        var tokenClient = new RestClientClientCredentialsTokenResponseClient();
        tokenClient.setRestClient(mtlsTokenEndpoint(sslBundles.getBundle(properties.sslBundle()), properties.timeout()));
        // The default converter already fits tls_client_auth: client_id in the form (for any method but
        // client_secret_basic), no Authorization header. Setting it explicitly also lifts the guard that lets
        // only client_secret_basic, client_secret_post and none through by default.
        tokenClient.setParametersConverter(new DefaultOAuth2TokenRequestParametersConverter<>());

        var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, authorizedClients);
        manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
                .clientCredentials(clientCredentials -> clientCredentials.accessTokenResponseClient(tokenClient))
                .build());
        return manager;
    }

    /**
     * Spring Security's default token-endpoint client (form in, token response or OAuth 2.0 error out),
     * on a JDK HttpClient whose keystore presents the client certificate and whose truststore checks Keycloak's.
     */
    private static RestClient mtlsTokenEndpoint(SslBundle sslBundle, Duration timeout) {
        return RestClient.builder()
                .requestFactory(ClientHttpRequestFactoryBuilder.jdk()
                        .build(HttpClientSettings.ofSslBundle(sslBundle).withTimeouts(timeout, timeout)))
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
                .build();
    }
}
