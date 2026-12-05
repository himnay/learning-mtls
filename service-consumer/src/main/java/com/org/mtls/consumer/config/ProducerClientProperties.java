package com.org.mtls.consumer.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Connection settings for the downstream service-producer.
 *
 * @param baseUrl              HTTPS base URL of service-producer
 * @param sslBundle            name of the {@code spring.ssl.bundle.*} entry holding the client identity and truststore
 * @param timeout              connect and read timeout
 * @param oauth2RegistrationId {@code spring.security.oauth2.client.registration.*} entry whose access token is sent
 */
@ConfigurationProperties(prefix = "clients.producer")
public record ProducerClientProperties(
        String baseUrl,
        String sslBundle,
        @DefaultValue("5s") Duration timeout,
        @DefaultValue("service-producer") String oauth2RegistrationId) {}
