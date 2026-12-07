# <span style="color:hsl(45,85%,55%)">oauth-jwt — access-token validation by `kid`</span>

A small library used by both services. It provides a Spring Security `JwtDecoder` that checks
Keycloak access tokens with **Auth0 [java-jwt][java-jwt] 4.6.2** and picks the verification key by
the token's **`kid`** from the issuer's JWKS with **Auth0 [jwks-rsa][jwks-rsa] 0.24.2**. It replaces
Spring Boot's default Nimbus decoder. The big picture is in the
[root README, section 20](../README.md#oauth2).

<a id="classes"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-classes"><img src="images/icons/heading/README/00-classes.svg" height="36" align="middle" alt="Classes"></a></span>

| Class | Does |
|---|---|
| `IssuerJwkProvider` | jwks-rsa `JwkProvider` for an OIDC issuer. First call: reads `<issuer>/.well-known/openid-configuration`, checks its `issuer`, takes `jwks_uri`. Then delegates to jwks-rsa: keys cached by `kid` (10 for 10 h by default); a `kid` not in the cache downloads the JWKS again, at most 10 times a minute |
| `KidJwtDecoder` | `JwtDecoder`: decode header → `kid`, `alg` → key from the provider → java-jwt `Algorithm` chosen from the key type and `alg` (RS256/384/512, ES256/384/512) → `JWTVerifier` (signature, `iss`, `exp`/`nbf` ± 60 s, `exp` present) → `aud` check → Spring `Jwt` (header and payload parsed with Jackson 3) |

```java
// in each service's SecurityConfig
@Bean
JwtDecoder jwtDecoder(
        @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
        @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") List<String> audiences) {
    return KidJwtDecoder.forIssuer(issuer, audiences);
}
```

<a id="what-gets-rejected"></a>
## <span style="color:hsl(278,80%,58%)"><a name="h-00-what-gets-rejected"><img src="images/icons/heading/README/00-what-gets-rejected.svg" height="36" align="middle" alt="What gets rejected"></a></span>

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
| Discovery or JWKS download fails | `JwtException` (not `BadJwtException`) → `500`: a server problem, not a bad token |

Scope checks are not done here: `SecurityConfig` in each service maps `scope` to `SCOPE_*`
authorities and answers `403` when one is missing.

<a id="dependencies"></a>
## <span style="color:hsl(193,80%,58%)"><a name="h-00-dependencies"><img src="images/icons/heading/README/00-dependencies.svg" height="36" align="middle" alt="Dependencies"></a></span>

| Artifact | Scope | Why |
|---|---|---|
| `com.auth0:java-jwt` | compile | Signature and claim verification. Uses Jackson 2 internally; its version comes from Boot's `jackson-2-bom` (2.21.x) |
| `com.auth0:jwks-rsa` | compile | JWKS download, `kid` lookup, Guava cache, token-bucket rate limit |
| `tools.jackson.core:jackson-databind` | compile | Header/payload JSON → `Map` for Spring's `Jwt` (Boot 4's Jackson 3) |
| `spring-security-oauth2-jose`, `-resource-server` | compile | `JwtDecoder`, `Jwt`, `BadJwtException` |
| `spring-boot-starter-restclient` | compile | Reading the discovery document |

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
`use: enc` key, as Keycloak does), and it signs Keycloak-shaped tokens with java-jwt. The module
publishes it as a **test-jar**, which `service-producer`'s `MtlsIntegrationTest` uses.

| `KidJwtDecoderTest` | Checks |
|---|---|
| `validTokenBecomesSpringJwt` | headers, `azp`, `scope`, `aud` list, `Instant` times |
| `jwksIsDownloadedOnceAndCached` | two tokens → one JWKS download |
| `rotatedKeyIsPickedUpByRefetchingJwks` | new `kid` → second download → accepted |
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

[java-jwt]: https://github.com/auth0/java-jwt/tree/4.6.2
[jwks-rsa]: https://github.com/auth0/jwks-rsa-java/tree/0.24.2
