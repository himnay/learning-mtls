package com.org.mtls.consumer.config;

import com.org.mtls.consumer.client.ProducerClient;
import org.springframework.cloud.openfeign.EnableFeignClients;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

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
     */
    @Bean
    OAuth2AuthorizedClientManager producerAuthorizedClientManager(
            ClientRegistrationRepository registrations, OAuth2AuthorizedClientService authorizedClients) {
        var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, authorizedClients);
        manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder().clientCredentials().build());
        return manager;
    }
}
