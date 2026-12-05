package com.org.mtls.producer.config;

import com.org.mtls.jwt.KidJwtDecoder;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

/**
 * OAuth 2.0 resource server on top of mTLS. By the time a request gets here the TLS handshake has
 * authenticated the calling <em>machine</em> and {@code ClientCertificateFilter} has checked its CN;
 * this chain then requires a Keycloak access token that authorizes the calling <em>client</em>:
 * signed by the realm, {@code aud} containing {@code service-producer}, scope {@code greetings.read}.
 */
@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

    public static final String GREETINGS_READ = "SCOPE_greetings.read";

    /**
     * Replaces Boot's Nimbus decoder: Auth0 java-jwt + jwks-rsa — the token's {@code kid} picks the
     * key from the issuer's JWKS (see {@link KidJwtDecoder}). Issuer and audience stay in the usual Boot properties.
     */
    @Bean
    JwtDecoder jwtDecoder(
            @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
            @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") List<String> audiences) {
        return KidJwtDecoder.forIssuer(issuer, audiences);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth
                        // health stays open for probes; info is still guarded by the CN allow-list
                        .requestMatchers("/actuator/health/**", "/actuator/info", "/error").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/greetings/**").hasAuthority(GREETINGS_READ)
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                // bearer tokens, no cookies: nothing for CSRF to ride on
                .csrf(csrf -> csrf.disable())
                .build();
    }
}
