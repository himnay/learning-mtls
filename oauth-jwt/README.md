# <span style="color:hsl(45,85%,55%)">oauth-jwt — access-token validation by `kid`</span>

A small library used by both services. It provides a Spring Security `JwtDecoder` that checks
Keycloak access tokens with **Auth0 [java-jwt][java-jwt] 4.6.2** and picks the verification key by
the token's **`kid`** from the issuer's JWKS with **Auth0 [jwks-rsa][jwks-rsa] 0.24.2**. It replaces
Spring Boot's default Nimbus decoder. Its `CertificateBoundTokenValidator` adds the RFC 8705 check:
a certificate-bound token is accepted only with the client certificate it was issued to. The big
picture is in the [root README, section 20](../README.md#oauth2) and [20.10](../README.md#oauth2-rfc8705).

<a id="classes"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-classes"><img src="images/icons/heading/README/00-classes.svg" height="36" align="middle" alt="Classes"></a></span>

<img src="images/tables/README/classes.webp" width="860" alt="Table: Classes (IssuerJwkProvider, KidJwtDecoder, CertificateBoundTokenValidator)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Classes -->
| Class | Does |
|---|---|
| `IssuerJwkProvider` | jwks-rsa `JwkProvider` for an OIDC issuer. First call: reads `<issuer>/.well-known/openid-configuration`, checks its `issuer`, takes `jwks_uri`. Then delegates to jwks-rsa: keys cached by `kid` (at most 10); a `kid` not in the cache downloads the JWKS again, 10 times at once and then once every 6 seconds. After 10 hours all keys are dropped and it starts over, so a key the issuer has removed stops working. Connect and read timeouts are 5 s |
| `KidJwtDecoder` | `JwtDecoder`: decode header → `kid`, `alg` → key from the provider → java-jwt `Algorithm` chosen from the key type and `alg` (RS256/384/512, ES256/384/512) → `JWTVerifier` (signature, `iss`, `exp`/`nbf` ± 60 s, `exp` present) → `aud` check (at least one audience must be configured) → Spring `Jwt` (header and payload parsed with Jackson 3) → the extra validator set with `setJwtValidator`, if any; its errors become a `JwtValidationException` (a `BadJwtException`, so `401`) |
| `CertificateBoundTokenValidator` | `OAuth2TokenValidator<Jwt>` for RFC 8705 §3: compares `cnf.x5t#S256` with base64url(SHA-256(DER)) of the client certificate. `forCurrentRequest(required)` takes the certificate Tomcat verified in the handshake: request attribute `jakarta.servlet.request.X509Certificate`, read through Spring's `RequestContextHolder`. With `required = true` a token without `cnf` is refused (service-producer); with `false` it passes (service-consumer). A bound token is always checked |

</details>

```java
// in each service's SecurityConfig
@Bean
JwtDecoder jwtDecoder(
        @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
        @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") List<String> audiences) {
    KidJwtDecoder decoder = KidJwtDecoder.forIssuer(issuer, audiences);
    // RFC 8705. service-producer: mtls.require-certificate-bound-tokens (default true); service-consumer: false
    decoder.setJwtValidator(CertificateBoundTokenValidator.forCurrentRequest(true));
    return decoder;
}
```

The extra validator runs only after the signature, `iss`, `exp` and `aud` checks have passed.
`forCurrentRequest` needs the servlet request on the current thread. Spring Boot's
`RequestContextFilter` binds it before Spring Security's filter chain, which calls the decoder, so
this works on the servlet stack, not in WebFlux.

<a id="what-gets-rejected"></a>
## <span style="color:hsl(278,80%,58%)"><a name="h-00-what-gets-rejected"><img src="images/icons/heading/README/00-what-gets-rejected.svg" height="36" align="middle" alt="What gets rejected"></a></span>

<img src="images/tables/README/what-gets-rejected.webp" width="860" alt="Table: What gets rejected (Not a JWT, No kid in the header, kid not in the JWKS (also after a re-download), kid of Keycloak's encryption key (use: enc), alg: none, alg: HS256 (e.g. &quot;signed&quot; with the RSA public key), …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What gets rejected -->
| Token | Result |
|---|---|
| Not a JWT | `BadJwtException` `Malformed token: …` → `401` |
| No `kid` in the header | `401` `JWS header has no kid` |
| `kid` not in the JWKS (also after a re-download) | `401` `No signing key with kid '…' in the JWKS of …` |
| `kid` of Keycloak's encryption key (`use: enc`) | `401` `… not a signing key` |
| `alg: none`, `alg: HS256` (e.g. "signed" with the RSA public key), or `alg` ≠ the JWK's `alg` | `401` |
| Bad signature | `401` `The Token's Signature resulted invalid …` |
| Wrong `iss` | `401` |
| Expired beyond the 60 s skew / no `exp` | `401` `Jwt expired at …` / `… exp …` |
| `aud` without one of the configured audiences | `401` `The aud claim is not valid` |
| With `CertificateBoundTokenValidator`: `cnf.x5t#S256` ≠ the thumbprint of the request's client certificate | `401` `x5t#S256 of the client certificate does not match the cnf claim of the access token` |
| … a bound token on a request without a client certificate | `401` `Access token is certificate-bound, but the request has no client certificate` |
| … `cnf` that isn't an object or has no `x5t#S256` (e.g. only DPoP's `jkt`) | `401` `The cnf claim has no x5t#S256 certificate thumbprint` |
| … no `cnf` at all, with `required = true` | `401` `Access token is not certificate-bound (no cnf claim); this resource accepts only RFC 8705 tokens` |
| Discovery or JWKS download fails or times out | `JwtException` (not `BadJwtException`) → `500`: a server problem, not a bad token |

</details>

Scope checks are not done here: `SecurityConfig` in each service maps `scope` to `SCOPE_*`
authorities and answers `403` when one is missing.

<a id="dependencies"></a>
## <span style="color:hsl(193,80%,58%)"><a name="h-00-dependencies"><img src="images/icons/heading/README/00-dependencies.svg" height="36" align="middle" alt="Dependencies"></a></span>

<img src="images/tables/README/dependencies.webp" width="700" alt="Table: Dependencies (com.auth0:java-jwt, com.auth0:jwks-rsa, tools.jackson.core:jackson-databind, spring-security-oauth2-jose, -resource-server, spring-boot-starter-restclient)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Dependencies -->
| Artifact | Scope | Why |
|---|---|---|
| `com.auth0:java-jwt` | compile | Signature and claim verification. Uses Jackson 2 internally; its version comes from Boot's `jackson-2-bom` (2.21.x) |
| `com.auth0:jwks-rsa` | compile | JWKS download, `kid` lookup, Guava cache, token-bucket rate limit |
| `tools.jackson.core:jackson-databind` | compile | Header/payload JSON → `Map` for Spring's `Jwt` (Boot 4's Jackson 3) |
| `spring-security-oauth2-jose`, `-resource-server` | compile | `JwtDecoder`, `Jwt`, `BadJwtException`, `OAuth2TokenValidator`. They bring `spring-web`, whose `RequestContextHolder` gives `CertificateBoundTokenValidator` the current request |
| `spring-boot-starter-restclient` | compile | Reading the discovery document |

</details>

The aggregator manages the Auth0 versions. Don't import a third-party BOM into its
`dependencyManagement` without checking what it pins: one that pins Jackson 2 overrides Boot's
version and breaks actuator ([20.9](../README.md#oauth2-gotchas)).

<a id="testing"></a>
## <span style="color:hsl(331,80%,58%)"><a name="h-00-testing"><img src="images/icons/heading/README/00-testing.svg" height="36" align="middle" alt="Testing"></a></span>

```bash
mvn -pl oauth-jwt verify       # no Docker, no Keycloak
```

`FakeIssuer` (`src/test/java/com/org/mtls/jwt/testing`) plays Keycloak: a JDK `HttpServer` on a
random port serving the discovery document and a JWKS (published RSA keys with `use: sig` plus a
`use: enc` key, as Keycloak does), and it signs Keycloak-shaped tokens with java-jwt;
`boundToken(…, x5tS256)` adds `cnf.x5t#S256`. The module publishes it as a **test-jar**, which
`service-producer`'s `MtlsIntegrationTest` uses. `src/test/resources/certs` holds two public
certificates (no keys): all the validator needs.

<img src="images/tables/README/testing.webp" width="671" alt="Table: Testing (validTokenBecomesSpringJwt, jwksIsDownloadedOnceAndCached, rotatedKeyIsPickedUpByRefetchingJwks, keyRemovedFromTheJwksIsRejectedOnceTheCacheTtlHasPassed, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Testing -->
| `KidJwtDecoderTest` | Checks |
|---|---|
| `validTokenBecomesSpringJwt` | headers, `azp`, `scope`, `aud` list, `Instant` times |
| `jwksIsDownloadedOnceAndCached` | two tokens → one JWKS download |
| `rotatedKeyIsPickedUpByRefetchingJwks` | new `kid` → second download → accepted |
| `keyRemovedFromTheJwksIsRejectedOnceTheCacheTtlHasPassed` | key unpublished by the issuer → its tokens → `401` after the TTL |
| `refreshLimitIsPerMinuteAndNotOneRefillPerMinute` | limit 60 used up by made-up `kid`s → one second later a real key loads again |
| `unknownKidsDoNotHammerTheJwksEndpoint` | 30 made-up `kid`s → at most `limit + 1` downloads |
| `publishedKidWithWrongPrivateKeyFailsSignatureCheck` | right `kid`, wrong key → `401` |
| `tokenWithoutKidIsRejected` | |
| `hmacTokenSignedWithThePublicKeyIsRejected` | algorithm confusion |
| `unsignedTokenIsRejected` | `alg: none` |
| `malformedTokenIsRejected` | |
| `wrongAudienceIsRejected`, `wrongIssuerIsRejected` | |
| `expiredTokenIsRejectedAfterClockSkew` | accepted 30 s after `exp`, rejected 90 s after |
| `tokenWithoutExpIsRejected` | |
| `encryptionKeyIsNeverUsedForSignatures` | `use: enc` key |
| `unreachableIssuerIsAServerSideError` | `JwtException`, not `BadJwtException` |
| `issuerThatAcceptsTheConnectionButNeverAnswersTimesOut` | the same, within the timeout |
| `decoderWithoutAnAudienceIsRefused` | empty audience list → `IllegalArgumentException` at startup |
| `certificateBoundTokenPassesTheExtraValidatorOnItsCertificate` | bound token + its certificate → accepted; the validator sees `cnf` as a `Map` |
| `extraValidatorFailureIsABadJwtWithItsDescription` | `JwtValidationException`, a `BadJwtException`, with the validator's description |
| `extraValidatorRunsOnlyAfterTheSignatureIsVerified` | forged signature → rejected before the validator runs |

</details>

<img src="images/tables/README/certificateboundtokenvalidatortest-checks.webp" width="860" alt="Table: CertificateBoundTokenValidatorTest, Checks (thumbprintIsBase64UrlSha256OfTheDerCertificateLikeOpenssl, boundTokenOnTheConnectionOfItsCertificateIsValid, boundTokenOnAnotherCertificatesConnectionIsRejected, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| `CertificateBoundTokenValidatorTest` | Checks |
|---|---|
| `thumbprintIsBase64UrlSha256OfTheDerCertificateLikeOpenssl` | same value as the `openssl` pipeline in [20.10](../README.md#oauth2-rfc8705) |
| `boundTokenOnTheConnectionOfItsCertificateIsValid` | |
| `boundTokenOnAnotherCertificatesConnectionIsRejected` | mismatch message |
| `boundTokenWithoutClientCertificateIsRejected` | |
| `unboundTokenIsRejectedWhenBindingIsRequired`, `unboundTokenPassesWhenBindingIsOptional` | `required` = `true` / `false` |
| `confirmationWithoutCertificateThumbprintIsRejected` | DPoP-only `cnf.jkt`; `cnf` that isn't an object |
| `forCurrentRequestReadsTheVerifiedChainTomcatPutOnTheRequest` | `MockHttpServletRequest` with `jakarta.servlet.request.X509Certificate` |
| `forCurrentRequestWithoutRequestOrCertificateFindsNoCertificate` | no request bound, or no attribute |

</details>

[java-jwt]: https://github.com/auth0/java-jwt/tree/4.6.2
[jwks-rsa]: https://github.com/auth0/jwks-rsa-java/tree/0.24.2
