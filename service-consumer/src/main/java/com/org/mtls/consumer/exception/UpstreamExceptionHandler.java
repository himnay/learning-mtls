package com.org.mtls.consumer.exception;

import feign.FeignException;
import feign.RetryableException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** Maps failures talking to service-producer onto RFC 9457 problem responses. */
@Slf4j
@RestControllerAdvice
public class UpstreamExceptionHandler {

    /** Connection refused, TLS handshake failure (untrusted cert, missing client cert), timeouts. */
    @ExceptionHandler(RetryableException.class)
    ProblemDetail handleIoFailure(RetryableException ex) {
        log.error("Call to service-producer failed: {}", ex.getMessage());
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_GATEWAY, "service-producer unreachable or TLS handshake failed");
    }

    /** Keycloak unreachable, or it refused our client credentials: no token, so no call to the producer. */
    @ExceptionHandler(OAuth2AuthorizationException.class)
    ProblemDetail handleTokenFailure(OAuth2AuthorizationException ex) {
        log.error("Could not obtain an access token for service-producer: {}", ex.getError());
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_GATEWAY, "Could not obtain an access token for service-producer");
    }

    /** The producer has no greeting for the requested language — pass the 404 through. */
    @ExceptionHandler(FeignException.NotFound.class)
    ProblemDetail handleNotFound(FeignException.NotFound ex) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, "Greeting not found upstream");
    }

    /** The producer answered with any other error (403: CN not allow-listed or token lacks greetings.read; 401: token rejected). */
    @ExceptionHandler(FeignException.class)
    ProblemDetail handleErrorResponse(FeignException ex) {
        log.error("service-producer responded {}", ex.status());
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_GATEWAY, "service-producer responded " + ex.status());
    }
}
