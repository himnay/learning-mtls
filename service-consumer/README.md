# <span style="color:hsl(200,80%,58%)">service-consumer — mTLS + OAuth 2.0 REST Client</span>

<a id="table-of-contents"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-table-of-contents"><img src="images/icons/heading/README/00-table-of-contents.svg" height="36" align="middle" alt="Table of contents"></a></span>

1. 🧰 [Stack](#stack)
2. 🎯 [What this service does](#what-this-service-does)
3. ✨ [Features used](#features-used)
4. 🔐 [How the consumer does mutual TLS](#how-the-consumer-does-mutual-tls) — concepts: [Security, TLS & encryption](../README.md#security-goals)
5. 🌐 [API](#api)
6. 🚨 [Error mapping](#error-mapping)
7. ⚙️ [Configuration reference](#configuration-reference)
8. 🚀 [Running locally](#running-locally)
9. 🧪 [Testing](#testing)
10. 📁 [Project layout](#project-layout)
11. ⚠️ [Production notes](#production-notes)
12. ❓ [Q&A](#qa)
    - 12.1 [How do I create a keystore and a truststore from a CA-issued `.crt` file?](#qa-keystore-from-crt)
    - 12.2 [Does the CA email me the private key?](#qa-ca-private-key)
    - 12.3 [When exactly are the keystore and the truststore used?](#qa-when-stores-used)
    - 12.4 [What Spring Boot does at startup](#qa-stores-at-startup)
    - 12.5 [What happens when an HTTPS request comes in](#qa-stores-per-request)
    - 12.6 [Does a service need a keystore if it only calls another service, or only serves one?](#qa-keystore-by-role)
    - 12.7 [How can a service make HTTPS calls without a keystore, and why does mTLS need one?](#qa-https-without-keystore)
    - 12.8 [Do two services calling each other over mTLS need to swap truststores, or can they share one?](#qa-shared-truststore)
    - 12.9 [What is signing during the TLS handshake, and why does it need a private key?](#qa-handshake-signing)

<a id="stack"></a>
## <span style="color:hsl(278,80%,58%)">1. 🧰 <a name="h-01-stack"><img src="images/icons/heading/README/01-stack.svg" height="36" align="middle" alt="Stack"></a></span>

<img src="images/tables/README/stack.webp" width="860" alt="Table: Stack (Java, Spring Boot, Spring Cloud, Web, HTTP client, JSON, TLS, OAuth 2.0, Boilerplate, Dev loop, Tests, Build)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Stack -->
| Component    | Version / Detail                                                                                  |
|--------------|---------------------------------------------------------------------------------------------------|
| Java         | 27 (`maven.compiler.release` from super-pom; needs JDK 27+)                                       |
| Spring Boot  | 4.1.2 (via `learning-mtls` → `super-pom`)                                                         |
| Spring Cloud | 2025.1.4 (via `learning-bom`): OpenFeign 5.0.4                                                    |
| Web          | Spring MVC on embedded Tomcat, HTTPS (port `9443`)                                                |
| HTTP client  | Feign 13.6.1 [`@FeignClient`][FeignClient] on the JDK [`HttpClient`][HttpClient] (`feign-java11`) |
| JSON         | Jackson 3 (`tools.jackson`, the Spring Boot 4 default)                                            |
| TLS          | Spring Boot SSL bundles, PKCS12, TLS 1.3 / 1.2                                                    |
| OAuth 2.0    | Spring Security 7.1: OAuth2 client (client credentials → Keycloak over mTLS, RFC 8705) + resource server (`KidJwtDecoder`, Auth0 java-jwt + jwks-rsa) |
| Boilerplate  | Lombok + Java records                                                                             |
| Dev loop     | Spring Boot DevTools (auto-restart)                                                               |
| Tests        | JUnit Jupiter 6, [`@WebMvcTest`][WebMvcTest], Mockito, Spring Security Test (`jwt()`)             |
| Build        | Maven 3.9+                                                                                        |

</details>

<a id="what-this-service-does"></a>
## <span style="color:hsl(56,80%,50%)">2. 🎯 <a name="h-02-what-this-service-does"><img src="images/icons/heading/README/02-what-this-service-does.svg" height="36" align="middle" alt="What this service does"></a></span>

`service-consumer` is the **client side** of the mTLS pair. It exposes
`GET /api/v1/hello/{name}` and, for each request, calls
[`service-producer`](../service-producer/README.md) over HTTPS, presenting its own client
certificate and validating the producer's server certificate. Each call to the producer also carries
an access token the consumer gets from Keycloak by logging in with the same client certificate
(RFC 8705 `tls_client_auth`, no client secret). Keycloak binds the token to that certificate, so it
works only on the consumer's own mTLS connection ([root README, 20.10](../README.md#oauth2-rfc8705)).
Callers of `/api/v1/hello` must send a Keycloak token with scope `hello.read`
([root README, section 20](../README.md#oauth2)).

<img src="images/diagrams/readme-01-what-this-service-does.jpg" width="607" alt="What this service does">

Both sides validate each other:

<img src="images/tables/README/both-sides-validate-each-other.webp" width="700" alt="Table: Both sides validate each other (consumer → producer server cert, producer ← consumer client cert, consumer → Keycloak :8543 server cert, Keycloak ← consumer client cert)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Both sides validate each other -->
| Direction | Who validates | Against |
|---|---|---|
| consumer → producer server cert | consumer's Feign client (JDK [`HttpClient`][HttpClient]) | `ssl/truststore.p12` (demo root CA) + hostname (`localhost` SAN) |
| producer ← consumer client cert | producer's Tomcat + CN filter | producer truststore + `mtls.allowed-client-cns` |
| consumer → Keycloak `:8543` server cert | the token client's JDK `HttpClient`, same SSL bundle | `ssl/truststore.p12` + hostname (`localhost` SAN) |
| Keycloak ← consumer client cert | Keycloak's HTTPS listener + `client-x509` authenticator | `keycloak/tls/truststore.p12` + subject DN `O=com.org,CN=service-consumer` |

</details>

<a id="features-used"></a>
## <span style="color:hsl(193,80%,58%)">3. ✨ <a name="h-03-features-used"><img src="images/icons/heading/README/03-features-used.svg" height="36" align="middle" alt="Features used"></a></span>

<img src="images/tables/README/features-used.webp" width="780" alt="Table: Features used (Spring Boot SSL bundle (spring.ssl.bundle.jks.service-consumer), OpenFeign client (@FeignClient), @EnableFeignClients(clients = ProducerClient.class), Per-client Feign configuration, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Features used -->
| Feature | Where | Why |
|---|---|---|
| **Spring Boot SSL bundle** (`spring.ssl.bundle.jks.service-consumer`) | `application.yml` | Single definition of identity + trust, reused for the inbound server *and* the outbound client. |
| **OpenFeign client** ([`@FeignClient`][FeignClient]) | `client/ProducerClient` | Declarative interface: one Spring MVC–annotated method per producer endpoint; Feign generates the implementation. |
| **[`@EnableFeignClients(clients = ProducerClient.class)`][EnableFeignClients]** | `config/ProducerClientConfig` | Registers just this client. Kept off the application class so [`@WebMvcTest`][WebMvcTest] slices don't create Feign clients. |
| **Per-client Feign configuration** | `config/ProducerFeignConfiguration` | [`feign.Client`][Client] bean: Feign's [`Http2Client`][Http2Client] over a JDK [`HttpClient`][HttpClient] that Boot's [`JdkHttpClientBuilder`][JdkHttpClientBuilder] builds from [`HttpClientSettings.ofSslBundle(...)`][HttpClientSettings]. It carries the client cert, trust, TLS protocols and connect timeout. [`Request.Options`][Request] sets the per-request timeouts. Not a [`@Configuration`][Configuration], so its beans stay in this client's Feign context. |
| **[`@ConfigurationProperties`][ConfigurationProperties] record** | `config/ProducerClientProperties` | Type-safe `clients.producer.*` (base URL, bundle name, timeout with [`@DefaultValue`][DefaultValue]); `@FeignClient(url = "${clients.producer.base-url}")` reads the URL. |
| **[`@RestControllerAdvice`][RestControllerAdvice] → Problem Details** | `exception/UpstreamExceptionHandler` | Handshake / IO failures → `502`, no token from Keycloak → `502`, upstream `404` → `404`, other upstream errors → `502`, all as RFC 9457 JSON. |
| **OAuth 2.0 client credentials** | `config/ProducerClientConfig`, `config/ProducerFeignConfiguration` | `AuthorizedClientServiceOAuth2AuthorizedClientManager` gets and caches a token for registration `service-producer` (scope `greetings.read`); a Feign `RequestInterceptor` sends it as `Authorization: Bearer`. The token request goes to Keycloak's mTLS port through a `RestClientClientCredentialsTokenResponseClient` on the same SSL bundle: `tls_client_auth` (RFC 8705), no secret, token bound to the certificate. |
| **OAuth 2.0 resource server** | `config/SecurityConfig` | `/api/v1/hello/**` needs `aud` = `service-consumer` and scope `hello.read`; `KidJwtDecoder` picks the key by `kid`; `CertificateBoundTokenValidator` refuses certificate-bound tokens, since `:9443` sees no client certificate. Actuator stays open. |
| **Lombok** | [`@RequiredArgsConstructor`][RequiredArgsConstructor], [`@Slf4j`][Slf4j] | No hand-written constructors or logger fields. |
| **Records** | `Greeting`, `HelloResponse`, properties | Immutable DTOs. |
| **DevTools** | root `pom.xml` (runtime, optional) | Auto-restart on recompile; not packaged into the jar. |
| **Actuator `info` / `health`** | `management.*`, `info.app.*` | Includes the configured downstream URL. |
| **Custom banner** | `src/main/resources/banner.txt` | Name, versions, port at startup. |

</details>

<a id="how-the-consumer-does-mutual-tls"></a>
## <span style="color:hsl(331,80%,58%)">4. 🔐 <a name="h-04-how-the-consumer-does-mutual-tls"><img src="images/icons/heading/README/04-how-the-consumer-does-mutual-tls.svg" height="36" align="middle" alt="How the consumer does mutual TLS"></a></span>

### <span style="color:hsl(20,80%,58%)">4.1 Key material</span>

The consumer has one identity, `CN=service-consumer`, and uses it in both directions: as the client
certificate towards the producer and Keycloak, and as the server certificate on `:9443`.

<img src="images/tables/README/key-material.webp" width="700" alt="Table: Key material (ssl/service-consumer-keystore.p12, ssl/truststore.p12)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Key material -->
| File (classpath)                     | Contains | Used for |
|--------------------------------------|----------|----------|
| `ssl/service-consumer-keystore.p12`  | private key + cert `CN=service-consumer` (EKU `serverAuth,clientAuth`) + CA cert | Client cert sent to the producer; also server cert for `:9443` |
| `ssl/truststore.p12`                 | demo root CA only | Validating the server certificates of the producer and Keycloak |

</details>

What a certificate, keystore and truststore are is explained in the
[root README — PKI, keystores, TLS handshake](../README.md#pki).

Regenerate with this module's own script (shares the root CA in `../certs/out` with the producer's script):

```bash
service-consumer/src/main/resources/ssl/generate-certs.sh
```

It creates the CA on first run, issues a fresh `service-consumer` key + certificate and
rebuilds `truststore.p12`. The script is excluded from the jar.

The producer's script issues its own, separate `CN=service-consumer` test certificate (in
`service-producer/src/test/resources/ssl/`), so regenerating here doesn't touch that one. Both
scripts write `../certs/out`, and the last one to run wins.

### <span style="color:hsl(80,80%,50%)">4.2 Wiring</span>

The client is a plain interface; Feign generates the implementation:

```java
@FeignClient(name = "service-producer", url = "${clients.producer.base-url}", configuration = ProducerFeignConfiguration.class)
public interface ProducerClient {

    @GetMapping("/api/v1/greetings/{name}")
    Greeting fetchGreeting(@PathVariable("name") String name, @RequestParam("lang") String lang);
}
```

The mTLS identity comes from the client's own Feign configuration:

```java
public class ProducerFeignConfiguration {        // deliberately not a @Configuration

    @Bean
    Client producerFeignClient(SslBundles sslBundles, ProducerClientProperties properties) {
        HttpClientSettings settings = HttpClientSettings.ofSslBundle(sslBundles.getBundle(properties.sslBundle()))
                .withConnectTimeout(properties.timeout())
                .withRedirects(HttpRedirects.DONT_FOLLOW);

        return new Http2Client(new JdkHttpClientBuilder().build(settings));
    }

    @Bean
    Request.Options producerFeignOptions(ProducerClientProperties properties) {
        return new Request.Options(properties.timeout(), properties.timeout(), false);
    }
}
```

- **Why a custom [`feign.Client`][Client]?** Spring Cloud OpenFeign 5.0 has no SSL-bundle support. Its only
  TLS setting is `spring.cloud.openfeign.httpclient.disable-ssl-validation`. The client certificate
  therefore has to come from the `Client` bean.
- **Why [`JdkHttpClientBuilder`][JdkHttpClientBuilder]?** It's Spring Boot's own bundle-to-[`HttpClient`][HttpClient] mapping. It applies
  the SSL context and the bundle's enabled protocols / ciphers, exactly as Boot does for its own
  HTTP clients. [`Http2Client`][Http2Client] (from `feign-java11`) is Feign's transport for the JDK `HttpClient`.
- **Only a connect timeout on the settings.** `JdkHttpClientBuilder` rejects a read timeout
  (`'settings' must not have a 'readTimeout'`) because the JDK `HttpClient` has no client-wide one.
  Feign's [`Request.Options`][Request] supplies it per request instead.
- **Redirects are not followed.** The producer sends none, and following one could leave mTLS: a redirect
  to `http://` would let an unauthenticated server answer in the producer's place. A redirect becomes a
  `502` instead. The `false` in `Request.Options` has to match the client's own setting, otherwise
  Feign's `Http2Client` quietly builds a second client from the options.
- **Retries:** Spring Cloud OpenFeign's default [`Retryer`][Retryer] is `NEVER_RETRY`, so a failed handshake
  is not retried.
- **A third bean, `producerBearerTokenInterceptor`, adds the access token.** It's a Feign
  `RequestInterceptor`, left out of the snippet because it has nothing to do with TLS. For every
  call it asks the `OAuth2AuthorizedClientManager` for a token
  (`OAuth2AuthorizeRequest.withClientRegistrationId(id).principal(id)`: no end user, the client
  acts for itself) and sets `Authorization: Bearer <token>`. The manager caches the token until
  shortly before it expires, so Keycloak sees one token request per token lifetime, not one per call.

Hostname verification stays **on**: the producer cert's SAN must match the host in
`clients.producer.base-url`.

> Spring Cloud OpenFeign is feature-complete (maintenance mode). The Spring-native alternative is
> an [`@HttpExchange`][HttpExchange] interface backed by [`RestClient`][RestClient]. Boot 4 configures those per group, SSL
> bundle included, with `spring.http.serviceclient.<group>.ssl.bundle`; no custom client bean needed.

<a id="api"></a>
## <span style="color:hsl(300,70%,60%)">5. 🌐 <a name="h-05-api"><img src="images/icons/heading/README/05-api.svg" height="36" align="middle" alt="API"></a></span>

### <span style="color:hsl(20,80%,58%)">`GET /api/v1/hello/{name}?lang={code}`</span>

<img src="images/tables/README/get-api-v1-hello-name-lang-code.webp" width="700" alt="Table: GET /api/v1/hello/{name}?lang={code} (name, lang, Authorization)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: GET /api/v1/hello/{name}?lang={code} -->
| Param | In | Default | Description |
|---|---|---|---|
| `name` | path | — | Name to greet |
| `lang` | query | `en` | Passed through to the producer |
| `Authorization` | header | — | `Bearer <access token>` from Keycloak with scope `hello.read` (e.g. client `insomnia-client`) |

</details>

**200**

```json
{
  "consumer": "service-consumer",
  "callerClientId": "insomnia-client",
  "upstream": {
    "message": "Bonjour, himansu !",
    "language": "fr",
    "servedBy": "service-producer",
    "callerCn": "service-consumer",
    "callerClientId": "service-consumer",
    "timestamp": "2026-09-23T18:41:56.596346460Z"
  }
}
```

`upstream.callerCn` is the CN the **producer** read from our client certificate — proof that mTLS happened.
`callerClientId` is the OAuth client of the token that called us; `upstream.callerClientId` is ours,
from the token we sent the producer. Without a token: `401`; with a token lacking `hello.read`: `403`.

<a id="error-mapping"></a>
## <span style="color:hsl(0,70%,60%)">6. 🚨 <a name="h-06-error-mapping"><img src="images/icons/heading/README/06-error-mapping.svg" height="36" align="middle" alt="Error mapping"></a></span>

<img src="images/tables/README/error-mapping.webp" width="700" alt="Table: Error mapping (TLS handshake fails (untrusted producer cert, producer rejects our cert), connection refused, timeout, Keycloak unreachable or refuses our client certificate (no call to the producer is made), …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Error mapping -->
| Upstream outcome | Exception | Consumer response |
|---|---|---|
| TLS handshake fails (untrusted producer cert, producer rejects our cert), connection refused, timeout | [`feign.RetryableException`][RetryableException] (Feign wraps the [`IOException`][IOException]) | `502` — `service-producer unreachable or TLS handshake failed` |
| Keycloak unreachable or refuses our client certificate (no call to the producer is made) | `OAuth2AuthorizationException` | `502` — `Could not obtain an access token for service-producer` |
| Producer `404` (unknown language) | [`FeignException.NotFound`][FeignException] | `404` — `Greeting not found upstream` |
| Producer `401`/`403`, a redirect, or any other error | `FeignException` | `502` — `service-producer responded <status>`, e.g. `service-producer responded 403` |

</details>

Every error body is `application/problem+json`, for example:

```json
{"detail":"service-producer unreachable or TLS handshake failed","instance":"/api/v1/hello/x","status":502,"title":"Bad Gateway"}
```

<a id="configuration-reference"></a>
## <span style="color:hsl(30,80%,55%)">7. ⚙️ <a name="h-07-configuration-reference"><img src="images/icons/heading/README/07-configuration-reference.svg" height="36" align="middle" alt="Configuration reference"></a></span>

<img src="images/tables/README/configuration-reference.webp" width="860" alt="Table: Configuration reference (PRODUCER_URL, SSL_KEYSTORE_LOCATION, SSL_TRUSTSTORE_LOCATION, KEYSTORE_PASSWORD / TRUSTSTORE_PASSWORD, OAUTH_ISSUER_URI, OAUTH_CLIENT_ID, OAUTH_MTLS_TOKEN_URI)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Configuration reference -->
| Env var | Default | Purpose |
|---|---|---|
| `PRODUCER_URL` | `https://localhost:8443` | Producer base URL |
| `SSL_KEYSTORE_LOCATION` | `classpath:ssl/service-consumer-keystore.p12` | Override to `file:/path` for mounted secrets |
| `SSL_TRUSTSTORE_LOCATION` | `classpath:ssl/truststore.p12` | Same |
| `KEYSTORE_PASSWORD` / `TRUSTSTORE_PASSWORD` | `changeit` | Store passwords |
| `OAUTH_ISSUER_URI` | `http://localhost:8180/realms/mtls-demo` | Keycloak realm: issuer of inbound tokens; discovery + JWKS are read from here |
| `OAUTH_CLIENT_ID` | `service-consumer` | Our client id for tokens to the producer. No secret: the keystore's certificate authenticates us (`tls_client_auth`) |
| `OAUTH_MTLS_TOKEN_URI` | `https://localhost:8543/realms/mtls-demo/protocol/openid-connect/token` | Keycloak's token endpoint on its HTTPS port that asks for a client certificate |

</details>

<img src="images/tables/README/property-value.webp" width="700" alt="Table: Property, Value (server.port, spring.security.oauth2.resourceserver.jwt.audiences, spring.security.oauth2.client.registration.service-producer.scope, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Property | Value |
|---|---|
| `server.port` | `9443` |
| `spring.security.oauth2.resourceserver.jwt.audiences` | `service-consumer` |
| `spring.security.oauth2.client.registration.service-producer.scope` | `greetings.read` |
| `spring.security.oauth2.client.registration.service-producer.client-authentication-method` | `tls_client_auth` |
| `clients.producer.oauth2-registration-id` | `service-producer` |
| `clients.producer.ssl-bundle` | `service-consumer` |
| `clients.producer.timeout` | `5s`: connect timeout of the JDK [`HttpClient`][HttpClient] and Feign's per-request read timeout |

</details>

<a id="running-locally"></a>
## <span style="color:hsl(200,80%,55%)">8. 🚀 <a name="h-08-running-locally"><img src="images/icons/heading/README/08-running-locally.svg" height="36" align="middle" alt="Running locally"></a></span>

Start [`service-producer`](../service-producer/README.md#running-locally) first, then:

```bash
# at the repo root, first (and after oauth-jwt changes): the run below reads oauth-jwt from ~/.m2
mvn install -DskipTests
cd service-consumer
mvn spring-boot:run                               # DevTools restarts on recompile

# from certs/out (fresh clone? create the PEMs first: root README → Quick start, step 3)
TOKEN=$(curl -s -d grant_type=client_credentials -d client_id=insomnia-client \
  -d client_secret=insomnia-client-secret \
  http://localhost:8180/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" "https://localhost:9443/api/v1/hello/himansu?lang=fr"
```

Verify the consumer really validates the producer. Stop the consumer, then restart it with a
truststore that does **not** contain the demo CA:

```bash
# a throwaway CA that the producer's certificate does not chain to
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=Rogue CA" \
  -keyout /tmp/rogue.key -out /tmp/rogue.crt
keytool -importcert -noprompt -alias rogue -file /tmp/rogue.crt \
  -keystore /tmp/other-truststore.p12 -storetype PKCS12 -storepass changeit

SSL_TRUSTSTORE_LOCATION=file:/tmp/other-truststore.p12 mvn spring-boot:run
curl -k -H "Authorization: Bearer $TOKEN" https://localhost:9443/api/v1/hello/x
# 502 {"detail":"service-producer unreachable or TLS handshake failed", …}
# log: (certificate_unknown) PKIX path building failed … unable to find valid certification path to requested target executing GET https://…
```

Inbound HTTPS on `:9443` keeps working because the truststore is only used for outbound calls.
`:9443` doesn't request client certificates.

<a id="testing"></a>
## <span style="color:hsl(120,60%,45%)">9. 🧪 <a name="h-09-testing"><img src="images/icons/heading/README/09-testing.svg" height="36" align="middle" alt="Testing"></a></span>

```bash
mvn -pl service-consumer -am verify   # -am builds oauth-jwt too
```

`HelloControllerTest` ([`@WebMvcTest`][WebMvcTest] with `SecurityConfig` imported, `ProducerClient`
mocked with [`@MockitoBean`][MockitoBean], tokens simulated with Spring Security Test's `jwt()`):

<img src="images/tables/README/testing.webp" width="700" alt="Table: Testing (wrapsUpstreamGreeting, handshakeFailureBecomesBadGateway, upstreamNotFoundPassesThrough, upstreamForbiddenBecomesBadGateway, tokenEndpointFailureBecomesBadGateway, missingAccessTokenIsUnauthorized, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Testing -->
| Test | Expected |
|---|---|
| `wrapsUpstreamGreeting` | `200`, upstream greeting wrapped with `consumer` field |
| `handshakeFailureBecomesBadGateway` | [`RetryableException`][RetryableException] (cause [`SSLHandshakeException`][SSLHandshakeException]) → `502` problem detail |
| `upstreamNotFoundPassesThrough` | [`FeignException.NotFound`][FeignException] → `404` problem detail |
| `upstreamForbiddenBecomesBadGateway` | `FeignException.Forbidden` → `502`, `service-producer responded 403` |
| `tokenEndpointFailureBecomesBadGateway` | `OAuth2AuthorizationException` → `502`, `Could not obtain an access token for service-producer` |
| `missingAccessTokenIsUnauthorized` | no token → `401` |
| `tokenWithoutHelloScopeIsForbidden` | token with `SCOPE_greetings.read` only → `403` |

</details>

`MtlsTokenRequestTest` ([`@SpringBootTest`][SpringBootTest]) runs this module's real clients and its own
keystore over real TLS. A JDK `HttpsServer` on `127.0.0.1` requires a client certificate and plays both
Keycloak's token endpoint and the producer:

<img src="images/tables/README/test-expected.webp" width="860" alt="Table: Test, Expected (tokenRequestAuthenticatesWithTheFeignBundlesCertificateAndNoSecret, producerCallPresentsTheSameCertificateAndTheTokenBoundToIt, redirectFromTheProducerIsNotFollowed)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Test | Expected |
|---|---|
| `tokenRequestAuthenticatesWithTheFeignBundlesCertificateAndNoSecret` | The handshake carries the SSL bundle's certificate (`O=com.org,CN=service-consumer`). The form has `grant_type`, `client_id` and `scope`, but no `client_secret` or `client_assertion`, and there is no `Authorization` header. The returned token is the one the manager hands out |
| `producerCallPresentsTheSameCertificateAndTheTokenBoundToIt` | The Feign call presents the same certificate and sends the token as `Authorization: Bearer` |
| `redirectFromTheProducerIsNotFollowed` | A `302` to a plain-HTTP server fails with status `302`, and that server gets no request |

</details>

The producer's own checks are tested in `service-producer`'s `MtlsIntegrationTest`, with that module's
separately issued `CN=service-consumer` test keystore. No automated test runs both applications
together; for that, use the `curl` flow in [Running locally](#running-locally).

<a id="project-layout"></a>
## <span style="color:hsl(260,60%,65%)">10. 📁 <a name="h-10-project-layout"><img src="images/icons/heading/README/10-project-layout.svg" height="36" align="middle" alt="Project layout"></a></span>

```
service-consumer
├── pom.xml                                     parent: learning-mtls → super-pom
└── src
    ├── main
    │   ├── java/com/org/mtls/consumer
    │   │   ├── ConsumerApplication.java
    │   │   ├── client
    │   │   │   └── ProducerClient.java              @FeignClient → GET /api/v1/greetings/{name}
    │   │   ├── config
    │   │   │   ├── ProducerClientConfig.java        @EnableFeignClients + OAuth2AuthorizedClientManager, mTLS token client
    │   │   │   ├── ProducerClientProperties.java    clients.producer.*
    │   │   │   ├── ProducerFeignConfiguration.java  feign.Client on the SSL bundle, timeouts, bearer-token interceptor
    │   │   │   └── SecurityConfig.java              resource server for /api/v1/hello, KidJwtDecoder bean
    │   │   ├── controller
    │   │   │   └── HelloController.java             GET /api/v1/hello/{name}
    │   │   ├── dto
    │   │   │   ├── Greeting.java                    the producer's response
    │   │   │   └── HelloResponse.java               consumer, callerClientId, upstream
    │   │   └── exception
    │   │       └── UpstreamExceptionHandler.java    upstream failures → problem details
    │   └── resources
    │       ├── application.yml
    │       ├── banner.txt
    │       └── ssl/generate-certs.sh, service-consumer-keystore.p12, truststore.p12
    └── test/java/com/org/mtls/consumer
        ├── config/MtlsTokenRequestTest.java         token request + Feign call against a fake mTLS server
        └── controller/HelloControllerTest.java
```

<a id="production-notes"></a>
## <span style="color:hsl(0,80%,60%)">11. ⚠️ <a name="h-11-production-notes"><img src="images/icons/heading/README/11-production-notes.svg" height="36" align="middle" alt="Production notes"></a></span>

- The committed `.p12` files are **demo-only**; mount real stores and set `SSL_*_LOCATION=file:/…`.
- Replace `changeit`; inject store passwords from a secret manager.
- Inbound `:9443` is one-way TLS plus a bearer token. Add `server.ssl.client-auth: need` if callers must also present certificates.
- No client secret to protect: the consumer logs in to Keycloak with its certificate (RFC 8705), and its tokens are bound to it. A new certificate makes a cached token useless (the producer answers `401` until a new one is fetched). Both change only at restart here; with `reload-on-update` on the SSL bundle, also drop the cached token (`OAuth2AuthorizedClientService#removeAuthorizedClient`).
- For real traffic, add circuit breaking with `spring.cloud.openfeign.circuitbreaker.enabled=true` plus a
  Spring Cloud CircuitBreaker implementation (e.g. Resilience4j). Add an explicit [`Retryer`][Retryer] only for idempotent calls.

<a id="qa"></a>
## <span style="color:hsl(190,80%,50%)">12. ❓ <a name="h-12-q-a"><img src="images/icons/heading/README/12-q-a.svg" height="36" align="middle" alt="Q&amp;A"></a></span>

<a id="qa-keystore-from-crt"></a>
### <span style="color:hsl(20,80%,58%)">12.1 How do I create a keystore and a truststore from a CA-issued `.crt` file?</span>

**Q:** How can you create a keystore and a truststore from an X.509 `.crt` file issued by a CA?

**A:** The truststore needs only the CA certificate. The keystore also needs the **private key**, and a
`.crt` does not contain one: the CA only signed the public key from your CSR. The private key is
wherever the CSR was generated, either a `.key` file (openssl) or the keystore you ran
`keytool -certreq` against.

<img src="images/tables/README/how-do-i-create-a-keystore-and-a-truststore-from-a.webp" width="700" alt="Table: How do I create a keystore and a truststore from a CA-issued .crt file? (service-consumer.key: private key from the CSR step, service-consumer.crt: certificate issued by the CA, ca.crt: CA certificate, plus …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How do I create a keystore and a truststore from a CA-issued .crt file? -->
| File | `service-consumer-keystore.p12` | `truststore.p12` |
|---|---|---|
| `service-consumer.key`: private key from the CSR step | ✅ | ❌ |
| `service-consumer.crt`: certificate issued by the CA | ✅ | ❌ |
| `ca.crt`: CA certificate, plus any intermediates | ✅ as the chain | ✅ |

</details>

**Keystore, when the CSR was made with openssl** (the key is a `.key` file). This is what
`generate-certs.sh` does:

```bash
# check that key and certificate belong together: both hashes must be identical
openssl x509 -noout -pubkey -in service-consumer.crt | openssl sha256
openssl pkey -pubout -in service-consumer.key | openssl sha256

# with intermediates, bundle the chain first: cat intermediate.crt root.crt > ca.crt
openssl pkcs12 -export -name service-consumer \
  -inkey service-consumer.key -in service-consumer.crt -certfile ca.crt \
  -out service-consumer-keystore.p12 -passout pass:changeit
```

`-name` becomes the entry's alias. It must match `spring.ssl.bundle.jks.service-consumer.key.alias`
(`service-consumer`).

**Keystore, when the CSR was made with keytool** (the key already sits in a keystore). Import the CA
chain, then the signed certificate under the **same alias as the key**. That replaces the self-signed
placeholder, and the entry stays a `PrivateKeyEntry`:

```bash
keytool -importcert -noprompt -alias ca -file ca.crt \
  -keystore service-consumer-keystore.p12 -storepass changeit
keytool -importcert -alias service-consumer -file service-consumer.crt \
  -keystore service-consumer-keystore.p12 -storepass changeit
```

**Truststore**, the CA certificate only:

```bash
keytool -importcert -noprompt -alias mtls-demo-ca -file ca.crt \
  -keystore truststore.p12 -storetype PKCS12 -storepass changeit
```

The consumer's truststore must hold the CA that signed the **producer's** server certificate,
not `service-consumer.crt`. The JDK [`HttpClient`][HttpClient] also checks the producer certificate's SAN against the host in
`clients.producer.base-url`. For more CAs, repeat `-importcert` with another alias.

Ask the CA for extended key usage **`clientAuth`**. This module's certificate has
`serverAuth,clientAuth` because it is also the `:9443` server certificate. If a certificate's EKU
lacks `clientAuth`, the producer's handshake rejects it (`Extended key usage does not permit use for
TLS client authentication`). Public web CAs are phasing `clientAuth` out of
their TLS certificates, so mTLS client certificates normally come from a private CA, like the
demo CA here.

**Check the result**, then point the bundle at the new files with `SSL_KEYSTORE_LOCATION=file:/…` and
`SSL_TRUSTSTORE_LOCATION=file:/…` ([Configuration reference](#configuration-reference)):

```bash
# expect: Entry type: PrivateKeyEntry, Certificate chain length: 2 or more
keytool -list -v -keystore service-consumer-keystore.p12 -storepass changeit
# expect: one trustedCertEntry per CA
keytool -list -keystore truststore.p12 -storepass changeit
```

**Traps**

- **Lost private key:** it cannot be recovered. Generate a new key and CSR, and ask the CA to reissue
  the certificate (rekey).
- **DER instead of PEM** (binary, no `-----BEGIN`): convert it with
  `openssl x509 -inform der -in cert.cer -out cert.crt`.
- **Chain missing from the keystore:** clients that don't have the intermediate fail with
  `PKIX path building failed`.
- **mTLS:** each side has its own keystore (its own key and certificate), and each side's truststore
  holds the CA that signed the *other* side's certificate.

Keystore vs truststore and the store formats are covered in
[root README — keystores, truststores and file formats](../README.md#stores-and-formats).

<a id="qa-ca-private-key"></a>
### <span style="color:hsl(80,80%,50%)">12.2 Does the CA email me the private key?</span>

**Q:** Does the CA mail you the private key?

**A:** No. You generate the key pair and send the CA only a **CSR**: your public key and name, signed with
your private key. The CA sends back a certificate. It never has the private key, so it has nothing to
mail. For this module, `service-consumer.key` is created by `generate-certs.sh` and goes straight into
`service-consumer-keystore.p12`.

If your CA or PKI portal did generate the key for you, or you can't find your key, see the full answer in
the [producer README, 13.2](../service-producer/README.md#qa-ca-private-key). What a CSR contains is in
its [13.8](../service-producer/README.md#qa-csr), and the issuing steps are drawn in the
[root README, 7.2](../README.md#csr-flow).

<a id="qa-when-stores-used"></a>
### <span style="color:hsl(300,70%,60%)">12.3 When exactly are the keystore and the truststore used?</span>

**Q:** When exactly are the truststore and the keystore used in the service-consumer microservice?
What does Spring Boot do with them at startup, and what happens when an HTTPS request comes in?

**A:** Spring Boot **reads** both files once, while the application starts, and builds three
[`SSLContext`][SSLContext]s from them:

- one inside Tomcat, for inbound HTTPS on `:9443`;
- one inside the token client, for fetching access tokens from Keycloak on `:8543`;
- one inside the Feign client's JDK [`HttpClient`][HttpClient], for calls to the producer.

From then on the stores are only **consulted during a TLS handshake**: the keystore through the key
managers inside those contexts, the truststore through their trust managers. A request over an
already-open connection touches neither. Neither store encrypts any data either: the private key only
signs the handshake, and the traffic is encrypted with session keys that the handshake agrees on.

<img src="images/tables/README/when-exactly-are-the-keystore-and-the-truststore-u.webp" width="700" alt="Table: When exactly are the keystore and the truststore used? (Startup, A caller opens a connection to :9443, New connection to Keycloak :8543 or to the producer, Next calls over the same connection, New connection …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: When exactly are the keystore and the truststore used? -->
| When | Keystore `service-consumer-keystore.p12` | Truststore `truststore.p12` |
|---|---|---|
| Startup | read once, then built into all three `SSLContext`s | read once, then built into all three `SSLContext`s |
| A caller opens a connection to `:9443` | ✅ Tomcat sends the `CN=service-consumer` certificate and signs the handshake | ❌ loaded in Tomcat but never asked: `:9443` requests no client certificate |
| New connection to Keycloak `:8543` or to the producer | ✅ answers the server's `CertificateRequest` | ✅ checks the server's certificate chain and hostname |
| Next calls over the same connection | ❌ | ❌ |
| New connection that resumes the TLS session | ❌ | ❌ |

</details>

<a id="qa-stores-at-startup"></a>
### <span style="color:hsl(45,80%,50%)">12.4 What Spring Boot does at startup</span>

<img src="images/diagrams/readme-02-what-spring-boot-does-at-startup.jpg" width="360" alt="What Spring Boot does at startup">

1. **Registration.** [`SslAutoConfiguration`][SslAutoConfiguration] binds `spring.ssl.bundle.jks.service-consumer`: keystore,
   truststore, `key.alias` and `options.enabled-protocols`. [`SslPropertiesBundleRegistrar`][SslPropertiesBundleRegistrar] then registers
   it as a [`PropertiesSslBundle`][PropertiesSslBundle] in [`DefaultSslBundleRegistry`][DefaultSslBundleRegistry], the [`SslBundles`][SslBundles] bean. Nothing is read
   yet. [`JksSslStoreBundle`][JksSslStoreBundle] keeps each store behind a [`SingletonSupplier`][SingletonSupplier], which opens the file the
   first time the store is asked for.
2. **Tomcat is created.** This happens in `onRefresh`, before the application's own beans. Because of
   `server.ssl.bundle: service-consumer`, [`TomcatWebServerFactory`][TomcatWebServerFactory] applies the bundle through
   [`SslConnectorCustomizer`][SslConnectorCustomizer], which calls `getKeyStore()` and `getTrustStore()`. **This is the moment
   both `.p12` files are read**, once. Tomcat receives:
   - the two loaded [`KeyStore`][KeyStore] objects;
   - the key alias and password;
   - the enabled protocols;
   - `certificateVerification = none`, because `server.ssl.client-auth` isn't set.

   A wrong path or password fails right here, before anything else starts:
   `Could not load store: … Could not load store from 'file:/…'`.
3. **The two outbound clients are built** during bean creation: the token client in
   `ProducerClientConfig` and the Feign client in `ProducerFeignConfiguration`. Each fetches the bundle
   from `SslBundles` and passes it to [`JdkHttpClientBuilder`][JdkHttpClientBuilder], which calls
   [`SslBundle.createSslContext()`][SslBundle]. Behind that call, [`DefaultSslManagerBundle`][DefaultSslManagerBundle]:
   - checks that `key.alias` exists in the keystore;
   - builds a [`KeyManagerFactory`][KeyManagerFactory] from the keystore, wrapped in Spring's [`AliasKeyManagerFactory`][AliasKeyManagerFactory];
   - builds a PKIX [`TrustManagerFactory`][TrustManagerFactory] from the truststore;
   - calls [`SSLContext.init(keyManagers, trustManagers, null)`][SSLContext].

   Each context goes into its own [`HttpClient.newBuilder().sslContext(...)`][HttpClient], together with [`SSLParameters`][SSLParameters]
   carrying the enabled protocols. JSSE logs `found key for : service-consumer` and
   `adding as trusted certificates` on the `main` thread.
4. **Tomcat starts** at the end of the refresh. It builds its own `SSLContext` from the `KeyStore`
   objects it was given, keeping only the key entry named by `key.alias`. JSSE logs the same two lines
   again, then Boot logs `Tomcat started on port 9443 (https)`. Tomcat creates trust managers from the
   truststore as well, but with `certificateVerification = none` they are never consulted.

After startup the files are not read again, so replacing them on disk has no effect until a restart.
With `reload-on-update: true` and `file:` locations, Boot's file watcher re-registers the bundle and
pushes it to Tomcat (`SslConnectorCustomizer.update`). The two outbound `HttpClient`s, however, keep the
`SSLContext` they were built with.

<a id="qa-stores-per-request"></a>
### <span style="color:hsl(260,60%,65%)">12.5 What happens when an HTTPS request comes in</span>

<img src="images/diagrams/readme-03-what-happens-when-an-https-request-comes-in.jpg" width="1000" alt="What happens when an HTTPS request comes in">

**Inbound on `:9443`: keystore only.** Tomcat's NIO connector accepts the connection and runs the
server side of the handshake on an [`SSLEngine`][SSLEngine] from its [`SSLContext`][SSLContext]. Its key manager returns the
configured alias (`matching alias: service-consumer`), and Tomcat sends that certificate chain and
signs `CertificateVerify` with the private key. It sends no `CertificateRequest`, because
`certificateVerification` is `none`, so the truststore stays idle. Only after the handshake does Tomcat
decrypt the request and pass it through Spring Security's token check to
[`DispatcherServlet`][DispatcherServlet]. That's why `:9443` keeps working in the
rogue-truststore test under [Running locally](#running-locally).

**Outbound from Feign to the producer: both stores.** `HelloController` calls `ProducerClient`, and
Feign first asks for an access token (usually cached; otherwise the token client fetches one from Keycloak,
in a handshake that uses both stores the same way). Its [`Http2Client`][Http2Client] then passes the request to the JDK [`HttpClient`][HttpClient]. The client first looks for an open
connection to `localhost:8443`. Only when there is none does it open one and run the client side of
the handshake on the Feign `SSLContext`:

1. **The producer's `Certificate` arrives, and the truststore is used.** The trust manager validates
   the chain up to the demo root CA (`Found trusted certificate`). Because the `HttpClient` turns on
   hostname verification, it also checks that the certificate's SAN covers `localhost`. A failure here
   shows up as `PKIX path building failed`, and the consumer answers `502`.
2. **The producer's `CertificateRequest` is answered, and the keystore is used.** The producer runs
   with `client-auth: need`, and its request names the CAs it accepts
   (`CN=mTLS Demo Root CA, O=com.org`). The key manager picks a key whose certificate chains to one of
   them. Spring's [`AliasKeyManagerFactory`][AliasKeyManagerFactory] pins `key.alias` only in the server role; in the client role
   the JDK chooses by key type and issuer. With a single key entry, that is `service-consumer`
   (`matching alias: service-consumer`). The certificate chain is sent, and the private key signs
   `CertificateVerify`.
3. **With the handshake finished**, the HTTP request leaves the consumer, encrypted with the session
   keys.

**Every call after that uses neither store.**

- The JDK `HttpClient` keeps the connection in its pool, and Feign reuses it. A call made soon after
  the previous one needs no handshake at all; in the test run, the second call opened no connection.
  The pool drops a connection after 30 s without use (`jdk.httpclient.keepalive.timeout`, the JDK
  default); a call 50 s after the previous one needed a new connection.
- When a new connection is needed, the client resumes the TLS 1.3 session with the ticket it got from
  the first handshake (`Try resuming session`, then `Found resumable session. Preparing PSK message.`).
  No certificate travels in either direction, and neither store is consulted. The producer still
  reports `callerCn: service-consumer`, because the resumed session carries the certificate from the
  original handshake.
- Both stores come back into play only for a **full** handshake: after either service restarts, or
  once the session ticket expires.

The log messages quoted here come from a traced run with
`-Djavax.net.debug=ssl:handshake:keymanager:trustmanager` on the consumer. The class names come from
the Spring Boot 4.1.2 and Tomcat 11.0.27 sources. How to produce such a trace:
[root README — TLS handshake trace](../README.md#tls-handshake-trace). Every handshake message in
detail: [root README — the mTLS handshake step by step](../README.md#the-mtls-handshake).

<a id="qa-keystore-by-role"></a>
### <span style="color:hsl(165,80%,45%)">12.6 Does a service need a keystore if it only calls another service, or only serves one?</span>

**Q:** Does a service need a keystore if it only consumes an external service but doesn't expose
any REST API, or the other way round?

**A:** It depends on which side has to prove its identity, not on which way the calls go. A
**keystore** holds the service's *own* private key and certificate. It's needed whenever *this*
service must prove who it is in a TLS handshake. A **truststore** holds the CA certificates used to
check *the other side*.

<img src="images/tables/README/does-a-service-need-a-keystore-if-it-only-calls-an.webp" width="700" alt="Table: Does a service need a keystore if it only calls another service, or only serves one? (Only calls other services, Only calls other services, Only serves an API, Only serves an API, Only serves an API, TLS ends …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Does a service need a keystore if it only calls another service, or only serves one? -->
| Service | TLS mode | Keystore | Truststore |
|---|---|---|---|
| Only calls other services | one-way TLS (ordinary HTTPS) | ❌ not needed | only if the server's CA isn't already trusted by the JDK (`cacerts`), e.g. a private CA like the demo CA here |
| Only calls other services | mTLS: the server asks for a client certificate | ✅ its client certificate and key | same rule as above |
| Only serves an API | HTTPS | ✅ its server certificate and key | ❌ not needed |
| Only serves an API | mTLS (`client-auth: need`) | ✅ | ✅ the CAs whose client certificates it accepts |
| Only serves an API, TLS ends in front of it (ingress, load balancer, service mesh) | plain HTTP inside | ❌ | ❌ |

</details>

- **A pure client using ordinary HTTPS needs no keystore.** Calling a public API only requires
  trusting the server's CA, and the JDK's default truststore already holds the public CAs. There is
  nothing to configure.
- **A pure client needs a keystore as soon as the server asks for a client certificate (mTLS).**
  In Spring Boot two different components are involved, one on each service:
  - **On the called service, Tomcat does the asking.** With `server.ssl.client-auth: need`, Spring
    Boot's [`SslConnectorCustomizer`][SslConnectorCustomizer] configures the embedded Tomcat to send a
    `CertificateRequest` in every handshake and to refuse connections without a client certificate.
    That service's own stores go to Tomcat through `server.ssl.bundle`: the keystore for its *server*
    certificate, and the truststore to check the client's certificate.
  - **On the calling service, the HTTP client does the answering.** Tomcat plays no part in an
    outbound call. The client certificate must come from the [`SSLContext`][SSLContext] of the HTTP
    client making the call: Feign, [`RestClient`][RestClient], `WebClient` or the JDK
    [`HttpClient`][HttpClient]. In Spring Boot you give that client an SSL bundle that contains a
    keystore; this project does it with [`HttpClientSettings`][HttpClientSettings]`.ofSslBundle(...)` in `ProducerFeignConfiguration`.
  - **No keystore in the client's `SSLContext` means no certificate to send.** The client answers the
    `CertificateRequest` with an empty certificate list, and Tomcat on the called service aborts the
    handshake. A JDK 27 client without key managers calling the producer got
    [`SSLHandshakeException`][SSLHandshakeException]`: (certificate_required) Received fatal alert: certificate_required`.
    The same client with the consumer's keystore got `200` with `callerCn: service-consumer`.
- **A pure server always needs a keystore for HTTPS**, because it must present a certificate and sign
  the handshake with its private key. It needs a truststore only if it verifies client certificates.

**What that means for this module.** The consumer uses its keystore for both roles: as the client
certificate towards the producer and Keycloak, and as the server certificate on `:9443`. Spring Boot hands the same
bundle to three places: to Tomcat through `server.ssl.bundle` (the server role on `:9443`), and to the
Feign client and the token client through `clients.producer.ssl-bundle` (the client role towards the
producer and Keycloak).

- If the consumer exposed no API at all, it would still need `service-consumer-keystore.p12`, because
  the producer runs `client-auth: need`.
- If the producer stopped asking for client certificates, the consumer would need no keystore for its
  calls. It would still need a truststore with the demo CA, because the producer's certificate comes
  from a private CA.

In Spring Boot, an SSL bundle may hold just one of the two stores:

- **Truststore only:** gives an HTTP client trust in a private CA without presenting a client
  certificate.
- **Keystore only:** trust falls back to the JDK's default truststore. [`DefaultSslManagerBundle`][DefaultSslManagerBundle]
  initialises the [`TrustManagerFactory`][TrustManagerFactory] with `null`, and `null` means the JDK default.
- **Server side:** `server.ssl.bundle` needs the keystore. Add a truststore and
  `server.ssl.client-auth: need` only for mTLS.

<a id="qa-https-without-keystore"></a>
### <span style="color:hsl(30,80%,55%)">12.7 How can a service make HTTPS calls without a keystore, and why does mTLS need one?</span>

**Q:** Why doesn't a service need a keystore if it has to make HTTPS calls? How can it build an
[`SSLContext`][SSLContext] for an HTTPS call without one? And what changes with mTLS?

**A:** Because in ordinary (one-way) TLS only the **server** proves who it is. A keystore holds a
private key, and only the side that must prove its identity needs one. A client needs just two
things, and neither comes from a keystore:

1. **Trust anchors, to check the server.** The server sends its certificate chain and signs the
   handshake (`CertificateVerify`) with its private key. The client checks that the chain ends at a CA
   it trusts, and that the certificate covers the host it dialled. That takes a **truststore**, which
   holds only public CA certificates. The JDK ships one: `$JAVA_HOME/lib/security/cacerts`, a
   password-less PKCS#12 file with 111 public CAs in JDK 27 and no private keys.
2. **Session keys, to encrypt the traffic.** These are not stored anywhere. Every handshake runs an
   ephemeral key exchange (X25519, a form of ECDHE; on JDK 27 the hybrid `X25519MLKEM768`, X25519
   plus post-quantum ML-KEM-768). Each side creates a throwaway key pair in memory, they swap the
   public halves in `ClientHello` and `ServerHello`, and both derive the same secret.
   So the client takes part in the encryption without owning any long-term key. A keystore's private
   key only ever *signs* the handshake; it never encrypts the traffic.

<img src="images/diagrams/readme-04-how-can-a-service-make-https-calls-without-a.jpg" width="907" alt="How can a service make HTTPS calls without a keystore, and why does mTLS need one?">

**How the `SSLContext` is built without one.** `SSLContext.init(keyManagers, trustManagers, random)`
accepts `null` key managers. With no key managers the client simply has no certificate to offer. If
a server asks for one (`CertificateRequest`), the client answers with an empty certificate list.

```java
// 1. Zero configuration: the JDK's default SSLContext has no key managers
//    (javax.net.ssl.keyStore is not set) and trusts the CAs in cacerts.
HttpClient client = HttpClient.newHttpClient();

// 2. Explicit: trust a private CA, still without a keystore
KeyStore trust = KeyStore.getInstance("PKCS12");
try (InputStream in = Files.newInputStream(Path.of("truststore.p12"))) {
    trust.load(in, "changeit".toCharArray());
}
TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
tmf.init(trust);                                 // tmf.init((KeyStore) null) would mean the JDK's cacerts
SSLContext ctx = SSLContext.getInstance("TLS");
ctx.init(null, tmf.getTrustManagers(), null);    // null key managers: no client certificate
HttpClient privateCaClient = HttpClient.newBuilder().sslContext(ctx).build();
```

Both variants were run on JDK 27 against `https://api.github.com`. Each gave `HTTP 200`, `TLSv1.3`,
`TLS_AES_128_GCM_SHA256` and *client certificate sent = false*. GitHub's certificate
(`CN=*.github.com`) is issued by Sectigo, one of the CAs in `cacerts`.

The classes in that code:

- [`HttpClient`][HttpClient]: the JDK's HTTP client, which takes the `SSLContext`.
- [`KeyStore`][KeyStore]: loads the `.p12` file, here holding only the CA certificate.
- [`TrustManagerFactory`][TrustManagerFactory]: turns those CA certificates into trust managers,
  which check the server.
- [`KeyManagerFactory`][KeyManagerFactory]: turns a keystore's private key into key managers,
  which present *our* certificate. This is the part a client without a keystore leaves out.

**In Spring Boot:**

- **Calling a public HTTPS API needs no SSL configuration at all.** [`RestClient`][RestClient], Feign
  and the JDK `HttpClient` fall back to the JDK's default trust store.
- **For a private CA**, declare a bundle with only a truststore and hand it to the client, e.g. with
  [`HttpClientSettings`][HttpClientSettings]`.ofSslBundle(...)`, as this project does.
  [`DefaultSslManagerBundle`][DefaultSslManagerBundle] then initialises the `KeyManagerFactory` without
  a keystore, so there is no client certificate to send.

```yaml
spring:
  ssl:
    bundle:
      jks:
        partner-api:
          truststore:                 # no keystore section
            location: classpath:ssl/partner-ca.p12
            password: changeit
```

**In mTLS the answer flips: the calling service *must* have a keystore.** In mTLS the server also asks
the client to prove who it is. Proving means the same thing for the client as for the server:
presenting a certificate *and* signing the handshake with the matching private key. A truststore
can't do that, because it holds only public CA certificates. So the calling service needs both
stores, for two different jobs:

<img src="images/tables/README/how-can-a-service-make-https-calls-without-a-keyst.webp" width="700" alt="Table: How can a service make HTTPS calls without a keystore, and why does mTLS need one? (Truststore (CA certificates), Keystore (own private key + certificate chain))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How can a service make HTTPS calls without a keystore, and why does mTLS need one? -->
| Store | Job in the mTLS handshake | Becomes, inside the `SSLContext` |
|---|---|---|
| **Truststore** (CA certificates) | Verify the *server's* certificate chain and hostname | trust managers, from `TrustManagerFactory` |
| **Keystore** (own private key + certificate chain) | Answer the server's `CertificateRequest`: send the *client* certificate chain and sign `CertificateVerify` with the private key | key managers, from `KeyManagerFactory` |

</details>

In the message flow, three things are added to the diagram above: the server sends a
`CertificateRequest`, and the client answers with its own `Certificate` and `CertificateVerify`. The
full mTLS handshake is drawn in the [root README, 10.5](../README.md#the-mtls-handshake).

The client's private key never leaves the client. `CertificateVerify` carries only a signature over the
handshake so far. The server checks that signature with the public key from the client's certificate,
which proves the client holds the matching private key. mTLS adds authentication of the client; the
traffic is still encrypted with the same ECDHE session keys as in one-way TLS.

**Building the `SSLContext` for mTLS.** It's the code above plus a `KeyManagerFactory`; the only
change is the first argument of `init`:

```java
KeyStore keys = KeyStore.getInstance("PKCS12");
try (InputStream in = Files.newInputStream(Path.of("service-consumer-keystore.p12"))) {
    keys.load(in, "changeit".toCharArray());
}
KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
kmf.init(keys, "changeit".toCharArray());         // private key + certificate chain

SSLContext ctx = SSLContext.getInstance("TLS");
ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);   // key managers + trust managers = mTLS
HttpClient mtlsClient = HttpClient.newBuilder().sslContext(ctx).build();
```

Run on JDK 27 against the producer, which runs `client-auth: need`, the difference is exactly that
argument:

<img src="images/tables/README/ctx-init-result.webp" width="700" alt="Table: ctx.init(...), Result (init(null, trust, null), init(kmf.getKeyManagers(), trust, null))">

<details><summary>Table as text (to search, copy and use the links)</summary>

| `ctx.init(...)` | Result |
|---|---|
| `init(null, trust, null)` | `SSLHandshakeException: (certificate_required) Received fatal alert: certificate_required` |
| `init(kmf.getKeyManagers(), trust, null)` | `200` with `callerCn: service-consumer` |

</details>

**In Spring Boot you don't write that code.** A bundle that holds both stores does it:

```yaml
spring:
  ssl:
    bundle:
      jks:
        service-consumer:
          key:
            alias: service-consumer
          keystore:                  # own key + certificate: makes this an mTLS client
            location: classpath:ssl/service-consumer-keystore.p12
            password: changeit
          truststore:                # the CA that signed the server's certificate
            location: classpath:ssl/truststore.p12
            password: changeit
```

[`SslBundle`][SslBundle]`.createSslContext()` builds the key managers from the keystore and the trust
managers from the truststore, then calls `SSLContext.init(keyManagers, trustManagers, null)`: the mTLS
version of the code above. `ProducerFeignConfiguration` hands the bundle to the JDK `HttpClient`
through `HttpClientSettings.ofSslBundle(...)`. Step by step: [12.4](#qa-stores-at-startup) and
[12.5](#qa-stores-per-request).

<a id="qa-shared-truststore"></a>
### <span style="color:hsl(120,60%,45%)">12.8 Do two services calling each other over mTLS need to swap truststores, or can they share one?</span>

**Q:** Do we have to exchange truststores when both microservices make HTTPS calls to each other with
mTLS? Can one truststore holding both services' certificate chains and hostnames be kept and used by
both?

**A:** They can share one, and nothing has to be exchanged, as long as both certificates are issued by
the same CA, which is the usual setup. Each side's truststore must hold the CA that signed the
*other* side's certificate. With a common CA, "the other side's CA" is the same certificate for both
services, so both truststores end up with identical contents.

This repo already works that way:

- Both `truststore.p12` files hold exactly one entry, `mtls-demo-ca` (`CN=mTLS Demo Root CA`), with
  the same SHA-256 fingerprint (`86:1A:4B:…:B3:82`). The files differ byte for byte only because
  PKCS#12 uses random salts.
- A run on JDK 27 with the files swapped still returned `200` with `callerCn: service-consumer`. The
  producer loaded the consumer's truststore, and the consumer loaded the producer's.

What goes into the shared truststore, and what doesn't:

<img src="images/tables/README/what-goes-into-the-shared-truststore-and-what-does.webp" width="700" alt="Table: What goes into the shared truststore, and what doesn't (The CA certificate (root, plus intermediates the peers don't send), Each service's own (leaf) certificate, Hostnames, Private keys)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What goes into the shared truststore, and what doesn't -->
| Item | In the truststore? | Why |
|---|---|---|
| The CA certificate (root, plus intermediates the peers don't send) | ✅ | Path validation needs only this: each side's certificate must chain up to it. |
| Each service's own (leaf) certificate | ❌ normally | Trusting the CA already accepts every certificate it issues. Adding leaves is *pinning*, and then every renewal means updating the other side's truststore: exactly the exchange you want to avoid. |
| Hostnames | ❌ never | A truststore holds no hostnames. The client compares the host it dialled with the SAN inside the *server's* certificate (`DNS:localhost` and `IP:127.0.0.1` here). |
| Private keys | ❌ never | They belong in each service's own **keystore**, which is never shared. |

</details>

When both services call each other:

- **Each service still needs its own keystore** with its own private key. Every certificate then acts
  as both a server and a client certificate. Its extended key usage must therefore include both
  `serverAuth` and `clientAuth`, as this repo's certificates do.
- **Only the calling side checks a hostname.** The calling service checks the other's SAN; the
  service being called checks no hostname at all. It identifies the caller from the certificate
  instead, as the producer's CN allow-list does.
- **With two different CAs** (two teams or companies), each truststore must hold the *other* side's
  CA. One combined truststore with both CAs works for both services, but it widens trust: each
  service then also accepts peers issued by its own CA. Inside one organisation that's usually fine.
  Across organisations, prefer separate truststores.
- **Sharing the file is safe, because it holds no secrets, only public certificates.** Protect its
  integrity all the same: anyone who can add a CA to the shared file gets their certificates accepted
  by both services.
- **Rotation:** with a shared CA, renewing one service's certificate touches only that service's
  keystore. Only rotating the CA itself changes the shared truststore:
  1. add the new CA;
  2. re-issue the certificates;
  3. remove the old CA.

In Spring Boot, both services can point their bundle's truststore at the same file, for example a
mounted secret. The keystore section stays per service:

```yaml
spring:
  ssl:
    bundle:
      jks:
        service-consumer:                    # same truststore settings in both services
          truststore:
            location: file:/etc/mtls/truststore.p12
            password: ${TRUSTSTORE_PASSWORD}
```

<a id="qa-handshake-signing"></a>
### <span style="color:hsl(200,80%,55%)">12.9 What is signing during the TLS handshake, and why does it need a private key?</span>

**Q:** What is signing during the TLS handshake, and why does it need a private key?

**A:** Signing is how each side proves, *during this very handshake*, that it owns the certificate it
just sent. A certificate is public: anyone can copy it and send it again, so presenting one proves
nothing. Ownership is proven by a fresh signature that only the holder of the matching private key
can produce.

**What gets signed.** In TLS 1.3 the proof is the `CertificateVerify` message, sent right after the
`Certificate` message. It carries a digital signature over:

1. 64 space bytes and a context string, either `TLS 1.3, server CertificateVerify` or
   `TLS 1.3, client CertificateVerify`. A server's signature can therefore never pass as a client's.
2. The hash of the handshake so far: every message from `ClientHello` on, including both sides'
   random values, both ephemeral ECDHE key shares and the certificate just sent.

The server signs in every full handshake. The client signs only in mTLS, after the server's
`CertificateRequest`. In this project both sides use `rsa_pss_rsae_sha256`, that is RSA-PSS over a
SHA-256 hash ([root README — what this project negotiates](../README.md#negotiated-parameters)).

**Why only a private key can do it.** Producing a signature is a calculation that needs the private
key. Checking one needs only the matching public key, which anyone can have. The peer takes the
public key from the certificate it just received and verifies the signature:

- **Valid:** the sender holds the private key that belongs to this certificate.
- **Invalid:** the peer aborts the handshake with a `decrypt_error` alert.

Try it with this repo's keys (the PEM files in `certs/out`, see
[root README — Quick start](../README.md#quick-start), step 3). Sign some bytes with the consumer's private
key, then verify:

```bash
cd certs/out
echo -n "stand-in for the handshake transcript" > transcript.bin
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sign service-consumer.key -out transcript.sig transcript.bin
openssl x509 -in service-consumer.crt -pubkey -noout > consumer-pub.pem
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -verify consumer-pub.pem -signature transcript.sig transcript.bin
```

<img src="images/tables/README/what-is-signing-during-the-tls-handshake-and-why-d.webp" width="700" alt="Table: What is signing during the TLS handshake, and why does it need a private key? (the consumer's public key, the consumer's public key, the producer's public key)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What is signing during the TLS handshake, and why does it need a private key? -->
| Verified with | Data | Result (OpenSSL 3.5) |
|---|---|---|
| the consumer's public key | unchanged | `Verified OK` |
| the consumer's public key | one byte changed | `Verification failure` (`bad signature`) |
| the producer's public key | unchanged | `Verification failure` |

</details>

The signature is 256 bytes, the size of the 2048-bit RSA key.

**Why the handshake transcript is what gets signed.** The transcript contains this connection's
random values and ephemeral key shares, which gives two guarantees:

- **No replay.** A signature captured from one handshake is useless in any other, because every
  transcript is different.
- **No man in the middle.** An attacker who swaps in their own ECDHE key share changes the
  transcript. Without the private key they can't sign the changed transcript, so the victim aborts.
  This is what ties the certificate's identity to the key exchange that protects the traffic.

**Two signatures, two private keys.**

<img src="images/diagrams/readme-05-what-is-signing-during-the-tls-handshake-and.jpg" width="1000" alt="What is signing during the TLS handshake, and why does it need a private key?">

- **The CA's signature** is made once, with the CA's private key. It vouches that the public key in
  the certificate belongs to `CN=service-consumer`. The peer checks it with the CA certificate from
  its truststore.
- **The `CertificateVerify` signature** is made in every full handshake, with the service's own
  private key from its keystore. It proves that whoever is on the other end right now holds that key.

Both are needed. The first alone could be replayed by anyone who copied the certificate. The second
alone proves possession of *a* key, but not whose key it is.

**Signing, not encrypting.** In TLS 1.3 the certificate's key only signs. The traffic keys come from
the ephemeral ECDHE exchange, so a private key stolen later can't decrypt recorded traffic (forward
secrecy). It would, however, let the thief impersonate the service until the certificate is revoked
or expires. The old TLS 1.2 `TLS_RSA_*` cipher suites used the certificate's key to *decrypt* the
session secret instead, and TLS 1.3 dropped them for that reason.

More on the private key itself: [the producer README's 13.6](../service-producer/README.md#qa-private-key).
Signature algorithms in general: [root README — digital signatures](../README.md#digital-signatures).

<!-- Library classes mentioned above, linked to their source at the versions this project builds with. -->

[AliasKeyManagerFactory]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/AliasKeyManagerFactory.java
[Client]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/Client.java
[Configuration]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-context/src/main/java/org/springframework/context/annotation/Configuration.java
[ConfigurationProperties]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/context/properties/ConfigurationProperties.java
[DefaultSslBundleRegistry]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/DefaultSslBundleRegistry.java
[DefaultSslManagerBundle]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/DefaultSslManagerBundle.java
[DefaultValue]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/context/properties/bind/DefaultValue.java
[DispatcherServlet]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-webmvc/src/main/java/org/springframework/web/servlet/DispatcherServlet.java
[EnableFeignClients]: https://github.com/spring-cloud/spring-cloud-openfeign/blob/v5.0.4/spring-cloud-openfeign-core/src/main/java/org/springframework/cloud/openfeign/EnableFeignClients.java
[FeignClient]: https://github.com/spring-cloud/spring-cloud-openfeign/blob/v5.0.4/spring-cloud-openfeign-core/src/main/java/org/springframework/cloud/openfeign/FeignClient.java
[FeignException]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/FeignException.java
[Http2Client]: https://github.com/OpenFeign/feign/blob/13.6.1/java11/src/main/java/feign/http2client/Http2Client.java
[HttpClient]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.net.http/share/classes/java/net/http/HttpClient.java
[HttpClientSettings]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-http-client/src/main/java/org/springframework/boot/http/client/HttpClientSettings.java
[HttpExchange]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-web/src/main/java/org/springframework/web/service/annotation/HttpExchange.java
[IOException]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/java/io/IOException.java
[JdkHttpClientBuilder]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-http-client/src/main/java/org/springframework/boot/http/client/JdkHttpClientBuilder.java
[JksSslStoreBundle]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/jks/JksSslStoreBundle.java
[KeyManagerFactory]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/KeyManagerFactory.java
[KeyStore]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/java/security/KeyStore.java
[MockitoBean]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-test/src/main/java/org/springframework/test/context/bean/override/mockito/MockitoBean.java
[PropertiesSslBundle]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot-autoconfigure/src/main/java/org/springframework/boot/autoconfigure/ssl/PropertiesSslBundle.java
[Request]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/Request.java
[RequiredArgsConstructor]: https://github.com/projectlombok/lombok/blob/v1.18.48/src/core/lombok/RequiredArgsConstructor.java
[RestClient]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-web/src/main/java/org/springframework/web/client/RestClient.java
[RestControllerAdvice]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-web/src/main/java/org/springframework/web/bind/annotation/RestControllerAdvice.java
[RetryableException]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/RetryableException.java
[Retryer]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/Retryer.java
[SingletonSupplier]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-core/src/main/java/org/springframework/util/function/SingletonSupplier.java
[Slf4j]: https://github.com/projectlombok/lombok/blob/v1.18.48/src/core/lombok/extern/slf4j/Slf4j.java
[SpringBootTest]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot-test/src/main/java/org/springframework/boot/test/context/SpringBootTest.java
[SslAutoConfiguration]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot-autoconfigure/src/main/java/org/springframework/boot/autoconfigure/ssl/SslAutoConfiguration.java
[SslBundle]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/SslBundle.java
[SslBundles]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/ssl/SslBundles.java
[SslConnectorCustomizer]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-tomcat/src/main/java/org/springframework/boot/tomcat/SslConnectorCustomizer.java
[SSLContext]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLContext.java
[SSLEngine]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLEngine.java
[SSLHandshakeException]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLHandshakeException.java
[SSLParameters]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLParameters.java
[SslPropertiesBundleRegistrar]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot-autoconfigure/src/main/java/org/springframework/boot/autoconfigure/ssl/SslPropertiesBundleRegistrar.java
[TomcatWebServerFactory]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-tomcat/src/main/java/org/springframework/boot/tomcat/TomcatWebServerFactory.java
[TrustManagerFactory]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/TrustManagerFactory.java
[WebMvcTest]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-webmvc-test/src/main/java/org/springframework/boot/webmvc/test/autoconfigure/WebMvcTest.java
