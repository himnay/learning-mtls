package com.org.mtls.consumer.dto;

/**
 * @param consumer       this service
 * @param callerClientId OAuth client ({@code azp}) of the token that called service-consumer
 * @param upstream       service-producer's answer; its {@code callerClientId} is service-consumer's own client
 */
public record HelloResponse(String consumer, String callerClientId, Greeting upstream) {}
