package com.org.mtls.producer.controller;

import com.org.mtls.producer.dto.Greeting;
import com.org.mtls.producer.entites.GreetingTemplate;
import com.org.mtls.producer.repository.GreetingTemplateRepository;
import com.org.mtls.producer.filter.ClientCertificateFilter;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequiredArgsConstructor
@RequestMapping("/api/v1/greetings")
public class GreetingController {

    private final GreetingTemplateRepository repository;

    @GetMapping("/{name}")
    public Greeting greet(
            @PathVariable String name,
            @RequestParam(defaultValue = "en") String lang,
            @RequestAttribute(ClientCertificateFilter.CLIENT_CN_ATTRIBUTE) String clientCn,
            @AuthenticationPrincipal Jwt token) {
        GreetingTemplate template = repository.findById(lang)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "No greeting template for language '" + lang + "'"));

        // azp = the OAuth client the token was issued to; callerCn = the certificate on the TLS connection
        return new Greeting(template.template().formatted(name), lang, "service-producer",
                clientCn, token.getClaimAsString("azp"), Instant.now());
    }
}
