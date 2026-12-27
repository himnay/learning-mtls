# <span style="color:hsl(55,80%,50%)">learning-mtls — Mutual TLS + OAuth 2.0 between Spring Boot services</span>

<a id="table-of-contents"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-table-of-contents"><img src="images/icons/heading/README/00-table-of-contents.svg" height="36" align="middle" alt="Table of contents"></a></span>

1. 🎯 [Overview](#overview)
    - 1.1 [mTLS in one picture](#mtls-in-one-picture)
2. 🧩 [Modules](#modules)
3. 🏗️ [Maven structure](#maven-structure)
4. 🔑 [Certificates and generate scripts](#certificates)
5. 🛡️ [Security goals and threat model](#security-goals)
6. 🧮 [Cryptographic building blocks](#crypto-building-blocks)
    - 6.1 [Symmetric encryption — AES](#symmetric-encryption)
    - 6.2 [Asymmetric cryptography — RSA and elliptic curves](#asymmetric-cryptography)
    - 6.3 [Hash functions — SHA-2](#hash-functions)
    - 6.4 [MAC and HMAC](#mac-and-hmac)
    - 6.5 [Digital signatures — RSA-PSS](#digital-signatures)
    - 6.6 [Key exchange — ECDHE and forward secrecy](#key-exchange)
    - 6.7 [Key derivation — HKDF and PBKDF2](#key-derivation)
    - 6.8 [AEAD — AES-GCM](#aead)
    - 6.9 [Salt, IV, nonce and randomness](#salt-iv-nonce)
7. 📜 [PKI — keys, certificates and CAs](#pki)
    - 7.1 [Certificate Authority and chain of trust](#chain-of-trust)
    - 7.2 [How a certificate is issued (CSR flow)](#csr-flow)
    - 7.3 [X.509 certificate anatomy](#x509-certificate-anatomy)
    - 7.4 [Certificate path validation (PKIX)](#path-validation)
    - 7.5 [Hostname verification — SAN vs CN](#hostname-verification)
    - 7.6 [Revocation — CRL and OCSP](#revocation)
8. 🗄️ [Keystores, truststores and file formats](#stores-and-formats)
    - 8.1 [Keystore vs truststore](#keystore-vs-truststore)
    - 8.2 [Are they identical? Can one be built from the other?](#keystore-truststore-identical)
    - 8.3 [PKCS#12 internals — how a `.p12` is protected](#pkcs12-internals)
    - 8.4 [File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS](#file-formats)
9. 🌐 [TCP/IP model — how a TLS call travels](#tcp-ip-model)
    - 9.1 [The four layers at a glance](#tcp-ip-layers)
    - 9.2 [Application layer — HTTP inside TLS](#tcp-ip-application)
    - 9.3 [Transport layer — TCP](#tcp-ip-transport)
    - 9.4 [Internet layer — IP](#tcp-ip-internet)
    - 9.5 [Network access layer — loopback, Ethernet, Wi-Fi](#tcp-ip-network-access)
    - 9.6 [One mTLS call through all four layers](#tcp-ip-one-call)
    - 9.7 [Encapsulation byte by byte](#tcp-ip-encapsulation)
    - 9.8 [What each layer reveals, and how each one fails](#tcp-ip-debugging)
10. 🔐 [TLS protocol](#tls-protocol)
    - 10.1 [TLS layers — handshake and record protocol](#tls-layers)
    - 10.2 [TLS 1.2 vs TLS 1.3](#tls12-vs-tls13)
    - 10.3 [Cipher suite anatomy](#cipher-suites)
    - 10.4 [What this project actually negotiates](#negotiated-parameters)
    - 10.5 [The mTLS handshake step by step](#the-mtls-handshake)
    - 10.6 [TLS 1.3 key schedule](#key-schedule)
    - 10.7 [TLS alerts and what they mean](#tls-alerts)
11. 🧷 [Authentication vs authorization](#authn-vs-authz)
12. 🌱 [How Spring Boot wires TLS (SSL bundles → JSSE)](#spring-ssl-wiring)
13. 🔑 [Secrets at rest — Jasypt `ENC(...)`](#secrets-at-rest)
    - 13.1 [Is Jasypt symmetric? — Jasypt vs mTLS](#jasypt-symmetric)
14. 🔍 [Inspecting and debugging](#inspecting-the-material)
    - 14.1 [Server-side TLS handshake trace](#tls-handshake-trace)
15. 🏭 [Production hardening checklist](#production-hardening)
16. 📖 [Glossary](#glossary)
17. 🚀 [Quick start](#quick-start)
18. 🔨 [Maven commands](#maven-commands)
19. 🧪 [Insomnia collection](#insomnia)
    - 19.1 [Import the collection](#insomnia-import)
    - 19.2 [Add the CA certificate — before calling any API](#insomnia-ca-certificate)
    - 19.3 [Add the client certificates — required for producer calls](#insomnia-client-certificates)
    - 19.4 [Folders and expected results](#insomnia-folders)
    - 19.5 [Troubleshooting](#insomnia-troubleshooting)
20. 🎫 [OAuth 2.0 with Keycloak — client credentials](#oauth2)
    - 20.1 [Two credentials per call](#oauth2-two-layers)
    - 20.2 [Keycloak in docker compose](#oauth2-keycloak)
    - 20.3 [The `mtls-demo` realm](#oauth2-realm)
    - 20.4 [Get a token and call the APIs](#oauth2-curl)
    - 20.5 [service-consumer as OAuth client — tokens for Feign](#oauth2-client)
    - 20.6 [Token validation by `kid` — Auth0 java-jwt + jwks-rsa](#oauth2-kid)
    - 20.7 [Status codes — 401 vs 403](#oauth2-status-codes)
    - 20.8 [Keycloak endpoints in Insomnia](#oauth2-insomnia)
    - 20.9 [Gotchas found while building this](#oauth2-gotchas)
    - 20.10 [RFC 8705 — mTLS client authentication and certificate-bound tokens](#oauth2-rfc8705)

<a id="overview"></a>
## <span style="color:hsl(278,80%,58%)">1. 🎯 <a name="h-01-overview"><img src="images/icons/heading/README/01-overview.svg" height="36" align="middle" alt="Overview"></a></span>

Two Spring Boot 4.1 services that talk over **HTTPS with mutual TLS**: each side proves its
identity with an X.509 certificate issued by a private demo CA, and each side validates the
other's certificate. The producer stores data in PostgreSQL and keeps its DB password
encrypted in configuration.

On top of the certificates, every API call carries an **OAuth 2.0 access token** from Keycloak.
The consumer gets its own with the **client credentials** grant before calling the producer, and
both services validate tokens by looking up the token's `kid` in Keycloak's JWKS
([section 20](#oauth2)). The consumer's token follows **RFC 8705**: Keycloak authenticates the
consumer by its client certificate instead of a secret and **binds the token to that certificate**,
so the producer rejects a copy of the token sent with any other certificate ([20.10](#oauth2-rfc8705)).

Just want to run it? Jump to [Quick start](#quick-start).

<img src="images/diagrams/readme-01-overview.jpg" width="702" alt="Overview">

<a id="mtls-in-one-picture"></a>
### <span style="color:hsl(200,80%,55%)">1.1 mTLS in one picture</span>

The whole project is one story in three parts. A CA gives each service a certificate, each service
loads its stores at startup, and then a greeting travels through both APIs:

<img src="images/diagrams/readme-02-mtls-in-one-picture.jpg" width="1000" alt="mTLS in one picture">

- **Build time (1–2).** Each service has its own key pair. The CA signs a certificate that ties the
  public key to the service's name; the private key stays with the service ([7.2](#csr-flow)). The
  service's key and certificate go into its **keystore**, the CA's certificate into its **truststore**
  ([section 8](#stores-and-formats)).
- **Startup (3–4).** Spring Boot opens both stores and hands them to Tomcat and to the HTTP client
  ([section 12](#spring-ssl-wiring)).
- **One-way TLS (5–6).** The caller checks the consumer's certificate against `ca.crt`. The consumer
  asks for no certificate back; it identifies the caller by an OAuth token.
- **Mutual TLS (7–9).** Both sides show a certificate and prove they hold its private key. Each checks
  the other's certificate against its own truststore. [10.5](#the-mtls-handshake) shows the real
  messages.
- **The request (10–12).** Being trusted is not yet being allowed: the producer also checks the name in
  the certificate and the token ([section 11](#authn-vs-authz)). The tokens come from Keycloak, which
  this picture leaves out; [20.1](#oauth2-two-layers) adds it.

Three things to remember:

- **The certificate is public; the private key is the proof.** Anyone can copy a certificate and send
  it. Only the holder of the private key can sign the handshake, so a copied certificate is useless on
  its own.
- **The keystore speaks, the truststore judges.** Each side proves itself with its own keystore and
  checks the other with its own truststore. Both truststores hold the same `ca.crt`, so one CA makes
  both sides trust each other.
- **The consumer's keystore has two jobs.** `service-consumer` is the server certificate on `:9443` and
  the client certificate towards the producer.

**The APIs**

<img src="images/tables/README/mtls-in-one-picture.webp" width="1001" alt="Table: MTLS in one picture (service-consumer, service-consumer, service-producer, service-producer, service-producer, service-producer)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: MTLS in one picture -->
| Service | Endpoint | Transport | Client certificate | Access token | Returns |
|---|---|---|---|---|---|
| service-consumer | `GET /api/v1/hello/{name}?lang={code}` | one-way TLS, `:9443` | not asked for | scope `hello.read` (`aud` service-consumer) | `HelloResponse`: `consumer`, `callerClientId`, `upstream` (the producer's greeting) |
| service-consumer | `GET /actuator/health`, `/actuator/info`, `/.well-known/oauth-protected-resource` | one-way TLS | not asked for | none | status, build info, RFC 9728 metadata |
| service-producer | `GET /api/v1/greetings/{name}?lang={code}` | mTLS, `:8443` | required, CN allow-listed | scope `greetings.read` (`aud` service-producer), bound to the client certificate (RFC 8705) | `Greeting`: `message`, `language`, `servedBy`, `callerCn`, `callerClientId`, `timestamp` |
| service-producer | `GET /actuator/health` | mTLS | required, any CN from the CA | none | status |
| service-producer | `GET /actuator/info` | mTLS | required, CN allow-listed | none | build info |
| service-producer | `GET /.well-known/oauth-protected-resource` | mTLS | required, CN allow-listed | none | RFC 9728 metadata, `tls_client_certificate_bound_access_tokens: true` |

</details>

Seeded languages: `en`, `fr`, `es`, `de`, `hi`; any other `lang` gives `404`. Full status codes are in
the module READMEs ([consumer](service-consumer/README.md#api), [producer](service-producer/README.md#api)).

**Who holds what**

<img src="images/tables/README/file-contains-secret-read-when-answers.webp" width="860" alt="Table: File, Contains, Secret?, Read when, Answers (ca.key, ca.crt, *-keystore.p12, truststore.p12)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| File | Contains | Secret? | Read when | Answers |
|---|---|---|---|---|
| `ca.key` | CA private key | **yes**: whoever has it can issue a certificate both services accept. Never deployed, never committed | build time only | — it *creates* trust by signing certificates |
| `ca.crt` | CA certificate (public key + name) | no | packed into every truststore, given to curl / Insomnia | — |
| `*-keystore.p12` | the service's **private key** + its certificate chain | **yes**: whoever has it *is* the service | startup | "Who am I?" |
| `truststore.p12` | only `ca.crt` | no, but tampering matters: an added CA is trusted | startup | "Do I believe the peer?" |

</details>

<a id="modules"></a>
## <span style="color:hsl(193,80%,58%)">2. 🧩 <a name="h-02-modules"><img src="images/icons/heading/README/02-modules.svg" height="36" align="middle" alt="Modules"></a></span>

<img src="images/tables/README/modules.webp" width="860" alt="Table: Modules (service-producer, service-consumer, oauth-jwt, docker-compose.yml, keycloak/realm-mtls-demo.json, keycloak/tls/, keycloak/generate-certs.sh, certs/out/ (git-ignored), insomnia-certs/ca.crt)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Modules -->
| Module | Role | Docs |
|----|----|----|
| [`service-producer`](service-producer) | mTLS server; reads greetings from PostgreSQL; CN allow-list; Jasypt-encrypted DB password; OAuth 2.0 resource server (scope `greetings.read`) | [README](service-producer/README.md) |
| [`service-consumer`](service-consumer) | mTLS client; calls the producer with its client cert via an OpenFeign client ([`@FeignClient`][FeignClient]) on the SSL bundle, plus a client-credentials token bound to that certificate (RFC 8705); resource server for its own API (scope `hello.read`) | [README](service-consumer/README.md) |
| [`oauth-jwt`](oauth-jwt) | Library: `KidJwtDecoder` — validates access tokens with Auth0 java-jwt, key picked by `kid` from the JWKS via jwks-rsa; `CertificateBoundTokenValidator` — RFC 8705 check of `cnf.x5t#S256` against the client certificate | [README](oauth-jwt/README.md) |
| `docker-compose.postgres.yml` | PostgreSQL `19` for the producer (host port 5432), shared by all projects |  |
| `docker-compose.yml` | Keycloak `26.8.2` (host ports 8180 HTTP, 8543 HTTPS with client certificates) | [20.2](#oauth2-keycloak) |
| [`keycloak/realm-mtls-demo.json`](keycloak/realm-mtls-demo.json) | Realm `mtls-demo`: clients, scopes, demo user — imported on Keycloak's first start | [20.3](#oauth2-realm) |
| `keycloak/tls/`, [`keycloak/generate-certs.sh`](keycloak/generate-certs.sh) | Keycloak's HTTPS keystore and the truststore that checks client certificates, both from the demo CA | [20.10](#oauth2-rfc8705) |
| `certs/out/` (git-ignored) | Shared root CA (`ca.key`, `ca.crt`) + PEM copies for `curl` / `openssl`. Written by the generate scripts, or extracted from the committed stores ([Quick start](#quick-start)) | — |
| [`insomnia-certs/ca.crt`](insomnia-certs/ca.crt) | The demo CA certificate (public), for Insomnia's CA setting ([Insomnia collection](#insomnia)) | — |

</details>

<a id="maven-structure"></a>
## <span style="color:hsl(331,80%,58%)">3. 🏗️ <a name="h-03-maven-structure"><img src="images/icons/heading/README/03-maven-structure.svg" height="36" align="middle" alt="Maven structure"></a></span>

```
org.springframework.boot:spring-boot-starter-parent:4.1.2
└── com.org.llm:super-pom:1.2.2           (Java 27, learning-bom, build-info, git-commit-id, enforcer, Surefire/Failsafe, profiles)
    └── com.org.mtls:learning-mtls        (this aggregator — shared deps: webmvc, actuator, Lombok, DevTools, webmvc-test;
        │                                  manages jasypt-spring-boot-starter 4.0.4, java-jwt 4.6.2, jwks-rsa 0.24.2, oauth-jwt)
        ├── oauth-jwt                     (plain jar + test-jar with FakeIssuer; built first)
        ├── service-producer              (depends on oauth-jwt)
        └── service-consumer              (depends on oauth-jwt)
```

`super-pom` is **not on Maven Central**. The aggregator declares it with an empty `<relativePath/>`,
so it must already be in your local repository (`mvn install` it from its own project). Its enforcer
requires Java 27+ and Maven 3.9+, and `maven.compiler.release` is 27, so the build needs **JDK 27 or
newer**. `learning-bom` also imports Spring Cloud 2025.1.4, which declares Boot 4.0.x and 4.1.x
compatible. The consumer's OpenFeign and Feign versions come from there.

<a id="certificates"></a>
## <span style="color:hsl(56,80%,50%)">4. 🔑 <a name="h-04-certificates-and-generate-scripts"><img src="images/icons/heading/README/04-certificates-and-generate-scripts.svg" height="36" align="middle" alt="Certificates and generate scripts"></a></span>

Each module owns a script next to its stores:

<img src="images/tables/README/each-module-owns-a-script-next-to-its-stores.webp" width="700" alt="Table: Each module owns a script next to its stores (service-producer/src/main/resources/ssl/generate-certs.sh, service-consumer/src/main/resources/ssl/generate-certs.sh, keycloak/generate-certs.sh)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Each module owns a script next to its stores -->
| Script | Writes |
|---|---|
| `service-producer/src/main/resources/ssl/generate-certs.sh` | `main/…/ssl/service-producer-keystore.p12`, `main/…/ssl/truststore.p12`, `test/…/ssl/service-consumer-keystore.p12`, `test/…/ssl/service-unknown-keystore.p12` |
| `service-consumer/src/main/resources/ssl/generate-certs.sh` | `main/…/ssl/service-consumer-keystore.p12`, `main/…/ssl/truststore.p12` |
| `keycloak/generate-certs.sh` | `keycloak/tls/keycloak-keystore.p12`, `keycloak/tls/truststore.p12` (Keycloak's HTTPS port `8543`, [20.10](#oauth2-rfc8705)) |

</details>

<img src="images/diagrams/readme-03-certificates-and-generate-scripts.jpg" width="997" alt="Certificates and generate scripts">

All three scripts sign with the **same root CA** (valid 10 years; the leaf certificates 825 days).
Whichever service script runs first creates it;
the others reuse it, and Keycloak's script never creates one. If the CA is ever recreated, run
**all three** so every truststore contains the new CA.
Scripts are excluded from the jars (`maven-jar-plugin`). The committed `.p12` files are demo
material so the project runs out of the box; `ca.key` is never committed.

```bash
service-consumer/src/main/resources/ssl/generate-certs.sh
service-producer/src/main/resources/ssl/generate-certs.sh
keycloak/generate-certs.sh          # needs the CA, so after a service script
# optional overrides: STORE_PASSWORD (default changeit), CA_DIR (default <repo>/certs/out)
```

Things worth knowing before you run them:

- **Running a script re-issues the committed `.p12` files.** To just get PEM files for `curl` on a
  fresh clone, extract them from the committed stores instead ([Quick start](#quick-start), step 3).
- **There are two `CN=service-consumer` certificates.** The consumer's script issues the consumer's
  real keystore. The producer's script issues the producer's *test* keystore (the integration-test
  client). They are separate key pairs with different serials, from the same CA and with the same
  CN. The producer accepts both because it only checks the chain and the CN, and Keycloak
  authenticates both as `service-consumer` (it matches the subject DN). A token, though, is bound
  to the one certificate it was fetched with ([20.10](#oauth2-rfc8705)).
- Both service scripts write `certs/out/service-consumer.{crt,key}`, so the PEM pair there belongs to
  whichever script ran last. Either pair works for `curl`.
- **`certs/out` exists only on your disk.** No committed store contains `ca.key`. If you delete
  `certs/out`, the next script run creates a new CA, so run **all three** scripts afterwards. The CA
  *certificate* can always be re-extracted from a committed truststore ([Quick start](#quick-start), step 3).

<a id="security-goals"></a>
## <span style="color:hsl(0,75%,60%)">5. 🛡️ <a name="h-05-security-goals-and-threat-model"><img src="images/icons/heading/README/05-security-goals-and-threat-model.svg" height="36" align="middle" alt="Security goals and threat model"></a></span>

<img src="images/tables/README/security-goals-and-threat-model.webp" width="860" alt="Table: Security goals and threat model (Confidentiality, Integrity, Server authentication, Client authentication, Authorization, Client identity per request, Proof of possession, Forward secrecy, Secrets at rest)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Security goals and threat model -->
| Goal | Meaning | Provided here by |
|---|---|---|
| **Confidentiality** | Only the two endpoints can read the traffic | TLS record encryption (AES-256-GCM) |
| **Integrity** | Tampering is detected | AEAD tag (GCM) on every TLS record |
| **Server authentication** | Consumer knows it's really talking to the producer | Producer cert chains to trusted CA + SAN matches host + `CertificateVerify` |
| **Client authentication** | Producer knows it's really the consumer | `client-auth: need` + consumer cert + `CertificateVerify` |
| **Authorization** | Authenticated caller is *allowed* to call this API | `ClientCertificateFilter` CN allow-list, then an OAuth 2.0 scope (`greetings.read` / `hello.read`) in a Keycloak access token |
| **Client identity per request** | The service knows which OAuth client is calling, independent of the connection | JWT `azp`, signature checked with the JWKS key named by `kid` ([20.6](#oauth2-kid)) |
| **Proof of possession** | A copied access token is useless to anyone else | Certificate-bound token (RFC 8705): `cnf.x5t#S256` names the client certificate, and the TLS handshake proves its private key ([20.10](#oauth2-rfc8705)) |
| **Forward secrecy** | Stolen long-term key can't decrypt past traffic | Ephemeral ECDHE key exchange: X25519, combined with post-quantum ML-KEM-768 (`X25519MLKEM768`) on JDK 27 |
| **Secrets at rest** | DB password not readable from config | Jasypt `ENC(...)` (PBKDF2 + AES-256-CBC) |

</details>

<img src="images/diagrams/readme-04-security-goals-and-threat-model.jpg" width="886" alt="Security goals and threat model">

<img src="images/tables/README/threat-without-mtls-control-in-this-project-what-t.webp" width="672" alt="Table: Threat, Without mTLS, Control in this project, What the attacker sees (Eavesdropping on the wire, Man-in-the-middle posing as producer, Unknown client calling producer, Valid-but-wrong service calling …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Threat | Without mTLS | Control in this project | What the attacker sees |
|---|---|---|---|
| Eavesdropping on the wire | Reads JSON, names | AES-256-GCM record encryption | Random-looking bytes |
| Man-in-the-middle posing as producer | Consumer talks to attacker | Consumer validates producer chain + SAN + `CertificateVerify` | Handshake fails: `PKIX path building failed` |
| Unknown client calling producer | Anyone can call the API | `client-auth: need` | Handshake fails (no/untrusted cert) |
| Valid-but-wrong service calling producer | — | CN allow-list | `403 Forbidden` |
| Client certificate stolen, no token | — | Bearer token also required | `401 Unauthorized` |
| Forged or tampered access token | — | Signature checked with the JWKS key its `kid` names; `alg` must fit the key. Copying a real `kid` doesn't help: the `kid` is public and only picks the public key; a matching signature needs Keycloak's private key | `401 invalid_token` |
| Token for another API replayed here | — | `aud` must name this service | `401 The aud claim is not valid` |
| Access token copied (log, proxy, heap dump) and replayed | — | Token bound to the consumer's certificate (RFC 8705); the producer compares `cnf.x5t#S256` with the handshake certificate | `401 invalid_token`, even with another trusted `CN=service-consumer` certificate |
| Client secret leaked | — | No secret: `service-consumer` logs in to Keycloak with its certificate (`tls_client_auth`) | Keycloak's `401 invalid_client` without the private key |
| Replay / reorder of records | — | TLS sequence numbers inside AEAD nonce | Records rejected, connection closed |
| Private key stolen later | Past traffic decryptable (static RSA) | ECDHE forward secrecy | Past sessions stay secret |
| Config file / repo leak | DB password exposed | Jasypt `ENC(...)`, master key only in env | Ciphertext only |
| Downgrade to old TLS | Weak protocol negotiated | `enabled-protocols: TLSv1.3,TLSv1.2` | TLS 1.1 refused (`protocol_version` alert) |

</details>

<a id="crypto-building-blocks"></a>
## <span style="color:hsl(200,80%,55%)">6. 🧮 <a name="h-06-cryptographic-building-blocks"><img src="images/icons/heading/README/06-cryptographic-building-blocks.svg" height="36" align="middle" alt="Cryptographic building blocks"></a></span>

Everything in TLS and in Jasypt is assembled from a small set of primitives.

<img src="images/diagrams/readme-05-cryptographic-building-blocks.jpg" width="1000" alt="Cryptographic building blocks">

<a id="symmetric-encryption"></a>
### <span style="color:hsl(20,80%,58%)">6.1 Symmetric encryption — AES</span>

One **shared secret key** both encrypts and decrypts. Fast (hardware AES-NI), used for bulk data.

<img src="images/tables/README/symmetric-encryption-aes.webp" width="700" alt="Table: Symmetric encryption — AES (Algorithm, Block size, Key sizes, Problem)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Symmetric encryption — AES -->
| Property | Value |
|---|---|
| Algorithm | AES (Rijndael), NIST standard |
| Block size | 128 bits (16 bytes) |
| Key sizes | 128 / 192 / **256** bits — this project uses AES-256 everywhere |
| Problem | Both sides need the same key → how do they agree on it over an untrusted network? → **key exchange** (6.6) |

</details>

A block cipher alone only encrypts one 16-byte block, so it needs a **mode of operation**:

<img src="images/tables/README/mode-how-used-in-notes.webp" width="700" alt="Table: Mode, How, Used in, Notes (CBC, GCM)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Mode | How | Used in | Notes |
|---|---|---|---|
| **CBC** | each block XOR-ed with previous ciphertext block; first block with an **IV** | Jasypt, PKCS#12 | Needs padding; no built-in integrity |
| **GCM** | counter mode + GHASH authentication tag | TLS 1.3 / 1.2 records | **AEAD** — encryption + integrity in one (6.8) |

</details>

<a id="asymmetric-cryptography"></a>
### <span style="color:hsl(80,80%,50%)">6.2 Asymmetric cryptography — RSA and elliptic curves</span>

A **key pair**: the **private key** stays secret, the **public key** is shared freely (inside a
certificate). What one key does, only the other can undo/verify.

<img src="images/diagrams/readme-06-asymmetric-cryptography-rsa-and-elliptic-curves.jpg" width="1000" alt="Asymmetric cryptography — RSA and elliptic curves">

<img src="images/tables/README/asymmetric-cryptography-rsa-and-elliptic-curves.webp" width="700" alt="Table: Asymmetric cryptography — RSA and elliptic curves (RSA, X25519 (ECDH on Curve25519), ECDSA / Ed25519)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Asymmetric cryptography — RSA and elliptic curves -->
| Algorithm | Based on | Role here | Size |
|---|---|---|---|
| **RSA** | Difficulty of factoring large numbers | Certificate keys; signing `CertificateVerify`; CA signing certs | 2048-bit leaves, 4096-bit CA |
| **X25519** (ECDH on Curve25519) | Elliptic-curve discrete log | Ephemeral TLS key exchange | 253-bit (~128-bit security) |
| ECDSA / Ed25519 | Elliptic curves | Alternative cert key types (not used here) | — |

</details>

In TLS 1.3, **RSA is only used for signatures**, never to encrypt the session key — that job
belongs to ECDHE, which is what gives forward secrecy.

<a id="hash-functions"></a>
### <span style="color:hsl(300,70%,60%)">6.3 Hash functions — SHA-2</span>

A hash maps any input to a fixed-size **fingerprint**. One-way (can't reverse), collision-resistant
(can't find two inputs with the same hash), avalanche (1-bit change → totally different output).

<img src="images/tables/README/hash-functions-sha-2.webp" width="700" alt="Table: Hash functions — SHA-2 (SHA-256, SHA-384, SHA-512)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Hash functions — SHA-2 -->
| Function | Output | Used for |
|---|---|---|
| SHA-256 | 32 bytes | Cert signatures (`sha256WithRSAEncryption`), RSA-PSS in handshake, PKCS#12 MAC, cert fingerprints |
| SHA-384 | 48 bytes | TLS 1.3 transcript hash + HKDF for `TLS_AES_256_GCM_SHA384` |
| SHA-512 | 64 bytes | Jasypt's HMAC-SHA512 inside PBKDF2 |

</details>

<a id="mac-and-hmac"></a>
### <span style="color:hsl(165,80%,45%)">6.4 MAC and HMAC</span>

A **MAC** (Message Authentication Code) is a keyed checksum: only someone with the key can
produce or verify it, so it proves **integrity + origin** for symmetric-key holders.

**HMAC** builds a MAC from a hash: `HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))`.

<img src="images/tables/README/mac-and-hmac.webp" width="700" alt="Table: MAC and HMAC (TLS 1.3 Finished message, HKDF (TLS key schedule), PBKDF2 (PKCS#12, Jasypt), PKCS#12 integrity MAC)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: MAC and HMAC -->
| Where HMAC appears | Purpose |
|---|---|
| TLS 1.3 `Finished` message | HMAC over the whole handshake transcript — proves nobody altered any handshake message |
| HKDF (TLS key schedule) | Extract/expand keys from the ECDHE secret |
| PBKDF2 (PKCS#12, Jasypt) | Pseudo-random function iterated over password + salt |
| PKCS#12 integrity MAC | HMAC-SHA256 over the whole `.p12` — detects tampering / wrong password |

</details>

<a id="digital-signatures"></a>
### <span style="color:hsl(45,80%,50%)">6.5 Digital signatures — RSA-PSS</span>

A signature is "a MAC anyone can verify": created with the **private** key, verified with the
**public** key. It proves the signer holds the private key and the data wasn't changed.

<img src="images/diagrams/readme-07-digital-signatures-rsa-pss.jpg" width="857" alt="Digital signatures — RSA-PSS">

<img src="images/tables/README/digital-signatures-rsa-pss.webp" width="700" alt="Table: Digital signatures — RSA-PSS (CA → certificate, Server CertificateVerify, Client CertificateVerify)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Digital signatures — RSA-PSS -->
| Signature | Where | Scheme |
|---|---|---|
| CA → certificate | Each cert's body signed by CA key | `sha256WithRSAEncryption` (PKCS#1 v1.5) |
| Server `CertificateVerify` | Producer signs handshake transcript | `rsa_pss_rsae_sha256` (verified with `openssl s_client`) |
| Client `CertificateVerify` | Consumer signs handshake transcript | `rsa_pss_rsae_sha256` |

</details>

**PSS** (Probabilistic Signature Scheme) adds a random salt to each signature and has a
security proof; TLS 1.3 **requires** PSS for RSA handshake signatures (PKCS#1 v1.5 is only
allowed inside certificates).

<a id="key-exchange"></a>
### <span style="color:hsl(260,60%,65%)">6.6 Key exchange — ECDHE and forward secrecy</span>

**Diffie-Hellman** lets two parties derive the same secret over a public channel without ever
sending it. **E**phemeral **E**lliptic-**C**urve DH (ECDHE) does this with a fresh key pair per
connection.

<img src="images/diagrams/readme-08-key-exchange-ecdhe-and-forward-secrecy.jpg" width="655" alt="Key exchange — ECDHE and forward secrecy">

**Forward secrecy:** because `a` and `b` are thrown away, recording today's traffic and
stealing `service-producer`'s RSA private key next year **does not** let anyone decrypt it —
the RSA key only *signed* the handshake, it never protected the session key.

**Why the signature matters:** plain DH is anonymous — a MITM could run DH with both sides.
The server's `CertificateVerify` signature (and the client's, in mTLS) binds the DH values to
certificate identities, defeating the MITM.

<a id="key-derivation"></a>
### <span style="color:hsl(120,60%,45%)">6.7 Key derivation — HKDF and PBKDF2</span>

A **KDF** turns some secret material into one or more properly-sized cryptographic keys.

<img src="images/tables/README/key-derivation-hkdf-and-pbkdf2.webp" width="700" alt="Table: Key derivation — HKDF and PBKDF2 (HKDF (HMAC-based extract-and-expand, RFC 5869), PBKDF2 (PKCS#5 v2, RFC 8018))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Key derivation — HKDF and PBKDF2 -->
| KDF | Input | Speed | Used by |
|---|---|---|---|
| **HKDF** (HMAC-based extract-and-expand, RFC 5869) | High-entropy secret (ECDHE output) | Fast — input is already strong | TLS 1.3 key schedule (10.6) |
| **PBKDF2** (PKCS#5 v2, RFC 8018) | Low-entropy **password** + salt | **Deliberately slow** (iterations) to resist guessing | PKCS#12 stores (2048–10000 iters), Jasypt (1000 iters) |

</details>

<img src="images/diagrams/readme-09-key-derivation-hkdf-and-pbkdf2.jpg" width="1000" alt="Key derivation — HKDF and PBKDF2">

<a id="aead"></a>
### <span style="color:hsl(30,80%,55%)">6.8 AEAD — AES-GCM</span>

**A**uthenticated **E**ncryption with **A**ssociated **D**ata encrypts *and* authenticates in
one step. Every TLS 1.3 record is AEAD-protected.

<img src="images/diagrams/readme-10-aead-aes-gcm.jpg" width="851" alt="AEAD — AES-GCM">

- Receiver recomputes the tag; any flipped bit → tag mismatch → `bad_record_mac` alert, connection dropped.
- The nonce includes the **record sequence number**, so replayed or reordered records fail.
- Contrast: AES-CBC (Jasypt, PKCS#12) needs a separate MAC for integrity — PKCS#12 adds an HMAC-SHA256; Jasypt relies on padding checks.

<a id="salt-iv-nonce"></a>
### <span style="color:hsl(340,70%,60%)">6.9 Salt, IV, nonce and randomness</span>

<img src="images/tables/README/salt-iv-nonce-and-randomness.webp" width="860" alt="Table: Salt, IV, nonce and randomness (Salt, IV (Initialisation Vector), Nonce (&quot;number used once&quot;), Random (ClientHello/ServerHello), Ephemeral key)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Salt, IV, nonce and randomness -->
| Term | Secret? | Must be | Feeds | Purpose | Examples here |
|---|---|---|---|---|---|
| **Salt** | No — stored in clear | Random, unique per derivation | KDF (PBKDF2) | Same password → different key; defeats rainbow tables and cross-value comparison | 16 B in Jasypt `ENC`, 8–20 B in `.p12` |
| **IV** (Initialisation Vector) | No — stored in clear | Unpredictable for CBC | Cipher (CBC) | Same key + same plaintext → different ciphertext | 16 B in Jasypt `ENC` and `.p12` |
| **Nonce** ("number used once") | No | **Never repeat** with the same key | Cipher (GCM) | Uniqueness of every encryption; repeat = catastrophic | TLS record nonce = IV ⊕ seq# |
| **Random** (ClientHello/ServerHello) | No | Fresh per handshake | Key schedule | Makes every session's keys unique; anti-replay | 32 B each |
| **Ephemeral key** | **Yes** — discarded after use | Fresh per handshake | ECDHE | Forward secrecy | X25519 key share |

</details>

All of these come from a **CSPRNG** ([`SecureRandom`][SecureRandom] in Java, `/dev/urandom`-backed in OpenSSL).
Weak randomness breaks everything above it.

<a id="pki"></a>
## <span style="color:hsl(193,80%,58%)">7. 📜 <a name="h-07-pki-keys-certificates-and-cas"><img src="images/icons/heading/README/07-pki-keys-certificates-and-cas.svg" height="36" align="middle" alt="PKI — keys, certificates and CAs"></a></span>

<img src="images/tables/README/pki-keys-certificates-and-cas.webp" width="700" alt="Table: PKI — keys, certificates and CAs (Key pair, Certificate, CA, Root CA, Intermediate CA, Leaf / end-entity, PKI)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: PKI — keys, certificates and CAs -->
| Term | What it is | In this project |
|---|---|---|
| **Key pair** | Private + public key (6.2) | RSA-2048 per service, RSA-4096 for the CA |
| **Certificate** | CA-signed statement: *"this public key belongs to this identity, for these purposes, until this date"* | `service-producer.crt`, `service-consumer.crt`, `service-unknown.crt` |
| **CA** | Entity whose signature relying parties trust | `mTLS Demo Root CA` |
| **Root CA** | Self-signed CA (issuer = subject); trust is *configured*, not proven | `ca.crt` in both truststores |
| **Intermediate CA** | CA signed by the root, used for day-to-day issuing so the root key can stay offline | not used (demo) |
| **Leaf / end-entity** | Cert for an actual service, `CA:FALSE` | the three service certs |
| **PKI** | The whole system: CAs, certs, policies, revocation, stores | this repo's scripts + stores |

</details>

<a id="chain-of-trust"></a>
### <span style="color:hsl(20,80%,58%)">7.1 Certificate Authority and chain of trust</span>

<img src="images/diagrams/readme-11-certificate-authority-and-chain-of-trust.jpg" width="931" alt="Certificate Authority and chain of trust">

Trust is **transitive through signatures**: the producer never saw `service-consumer.crt`
before, but it trusts the root, and the root's signature on the consumer cert verifies — so the
consumer cert is trusted. `service-unknown` is equally trusted at the TLS layer; only the CN
allow-list (section 11) stops it. (The fingerprint above belongs to the committed demo CA; it
changes whenever the CA is regenerated.)

#### Q&A — Is my CA self-signed? Am I acting as a CA?

**Q: `ca.crt` and `ca.key` are self-signed. So am I actually acting as a CA?**

**A:** Yes. `generate-certs.sh` makes you a **private root CA**:

```
subject = CN=mTLS Demo Root CA, O=com.org
issuer  = CN=mTLS Demo Root CA, O=com.org   ← same name: it signed itself
Basic Constraints: critical, CA:TRUE        ← allowed to sign other certificates
Key Usage: Certificate Sign, CRL Sign       ← that is all this key may do
openssl verify -CAfile ca.crt ca.crt → OK   ← its signature checks out with its own public key
```

**Every root CA is self-signed**, the public ones too (Let's Encrypt's `ISRG Root X1`, DigiCert's
roots). Nobody sits above a root. The difference is **who has the root certificate in their
truststore**:

<img src="images/tables/README/q-a-is-my-ca-self-signed-am-i-acting-as-a-ca.webp" width="700" alt="Table: Q&amp;A — Is my CA self-signed? Am I acting as a CA? (Root certificate, Trusted by, How it got trusted, Signs for, Fits)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Is my CA self-signed? Am I acting as a CA? -->
| | `mTLS Demo Root CA` | Public CA (Let's Encrypt, DigiCert) |
|---|---|---|
| Root certificate | self-signed | self-signed |
| Trusted by | only where you copied `ca.crt`: two truststores, curl `--cacert`, Insomnia | every OS, browser and JDK `cacerts`, by default |
| How it got trusted | you put it there | yearly audits (WebTrust), CA/Browser Forum rules, browser root programs |
| Signs for | anything you want | only names whose owner proves control (ACME challenges) |
| Fits | internal service-to-service mTLS | public websites |

</details>

That's why a browser warns on `https://localhost:9443` while the producer accepts the consumer:
the browser doesn't have your `ca.crt`, the producer's truststore does.

"Self-signed certificate" and "private CA" are different setups:

- **Self-signed leaf:** each service signs its own certificate, so every peer must trust every
  certificate one by one. A new service means updating every truststore.
- **Private CA (this project):** only the root is self-signed. The leaves are signed **by the CA**
  (issuer `mTLS Demo Root CA`, `CA:FALSE`, so a service can't sign for others). Each truststore
  holds one entry, `ca.crt`. A third service only needs a certificate signed by the CA; no
  truststore changes.

A production private CA adds an offline root plus an intermediate, revocation or short-lived
certificates, tooling (Vault PKI, AWS Private CA, `step-ca`, cert-manager) and an issuing policy
(SPIFFE/SPIRE). The power of a CA is its private key: whoever holds `ca.key` can mint certificates
both services trust, so it never goes into a service or into git.

#### Q&A — If a key pair is enough for RSA, why do we need a certificate?

**Q: If the public and private key are enough to do RSA, why do we need a certificate?**

**A:** Keys do the crypto. The certificate answers a different question: **whose key is this?**

When the producer sends a public key and signs `CertificateVerify` with the matching private key,
the consumer learns only that *whoever is at the other end holds the private key for this public
key*. Not **who** that is. Anyone can generate a key pair in a second and sign valid messages with it.

Without certificates, an attacker in the middle just sends their own key:

```
consumer ──► attacker ──► producer
             "I'm service-producer, here is my public key"  (their own)
```

The math checks out, the consumer is talking to the attacker, and they read everything, the token
included.

A certificate is a statement signed by a CA you already trust: **"this public key belongs to
`CN=service-producer`, valid from–to, for these purposes."** The consumer then checks two things:

<img src="images/tables/README/q-a-if-a-key-pair-is-enough-for-rsa-why-do-we-need.webp" width="700" alt="Table: Q&amp;A — If a key pair is enough for RSA, why do we need a certificate? (Chain leads to ca.crt in my truststore, CertificateVerify checks out with that public key)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — If a key pair is enough for RSA, why do we need a certificate? -->
| Check | Proves | Needs |
|---|---|---|
| Chain leads to `ca.crt` in my truststore | this public key belongs to `service-producer` (the CA vouches for it) | **certificate** |
| `CertificateVerify` checks out with that public key | the peer holds that key, now, in this handshake | **key pair** |

</details>

The attacker fails one of them either way: their own key has no certificate from your CA naming it
`service-producer`, and with the real producer certificate they lack the private key.

What a certificate carries besides the key:

<img src="images/tables/README/what-a-certificate-carries-besides-the-key.webp" width="700" alt="Table: What a certificate carries besides the key (Subject / SAN (CN=service-producer, localhost), Issuer + CA signature, Validity (notBefore / notAfter), Key Usage / EKU (serverAuth, clientAuth, CA:FALSE), Serial …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What a certificate carries besides the key -->
| Field | Why the bare key can't do it |
|---|---|
| Subject / SAN (`CN=service-producer`, `localhost`) | links the key to a name; hostname verification and the CN allow-list depend on it |
| Issuer + CA signature | someone you trust vouches for that link |
| Validity (`notBefore` / `notAfter`) | a stolen key stops working eventually |
| Key Usage / EKU (`serverAuth`, `clientAuth`, `CA:FALSE`) | limits what the key may do; a leaf can't act as a CA |
| Serial number | revocation (CRL / OCSP) |

</details>

Scale is the other reason. Without certificates every service would have to hold every other
service's public key ahead of time: N services means N² entries, and every key rotation means
updating everyone. With a CA each truststore holds **one** entry.

You *can* skip certificates if keys arrive some other trusted way:

- **SSH `known_hosts`:** trust the key on first connect and remember it. No CA by default, so the
  first connection could already be the attacker.
- **Pinning / raw public keys** (RFC 7250): you configure the exact key. Fine for one or two peers,
  painful to rotate.
- **This project's JWT validation:** the JWKS has bare keys (`n`, `e`) and no certificate is used.
  Trust comes from **where** the keys come from, the configured `issuer-uri`. Here that URL is
  plain `http://localhost:8180`, so an attacker on the network could swap the JWKS. In production
  serve it over HTTPS, and a certificate protects the key download after all.

**In short:** RSA proves *possession* of a key; the certificate proves *identity*, that the key
belongs to the name you meant to talk to. mTLS needs both.

<a id="csr-flow"></a>
### <span style="color:hsl(80,80%,50%)">7.2 How a certificate is issued (CSR flow)</span>

<img src="images/diagrams/readme-12-how-a-certificate-is-issued-csr-flow.jpg" width="1000" alt="How a certificate is issued (CSR flow)">

The private key **never leaves** the applicant — the CA only sees the public key in the CSR.

#### Q&A — Does the CSR come first?

**Q: So first is the CSR, then you create the certificate and the keys?**

**A:** The **key pair comes first**, then the CSR, then the certificate. A CSR can't exist without a
key: it carries the public key and is signed with the private key. The steps in
`service-consumer/src/main/resources/ssl/generate-certs.sh`:

```
0. CA (only once, if certs/out has no ca.key)
   openssl req -x509 -newkey rsa:4096 …        → ca.key + ca.crt (self-signed)

1. KEY PAIR + 2. CSR  (one command does both)
   openssl req -newkey rsa:2048 -nodes \
     -keyout service-consumer.key \             ← 1. new private key (public key is derivable from it)
     -out    service-consumer.csr \             ← 2. CSR: name + public key, signed with that private key
     -subj "/CN=service-consumer/O=com.org"

3. CA SIGNS → CERTIFICATE
   openssl x509 -req -in service-consumer.csr \
     -CA ca.crt -CAkey ca.key \                 ← the CA's private key signs
     -extfile service-consumer.ext \            ← SAN, EKU, CA:FALSE added here
     -out service-consumer.crt                  ← 3. certificate

4. KEYSTORE    openssl pkcs12 -export -inkey service-consumer.key -in service-consumer.crt -certfile ca.crt
5. TRUSTSTORE  keytool -importcert -file ca.crt
cleanup: rm service-consumer.csr
```

<img src="images/tables/README/q-a-does-the-csr-come-first.webp" width="700" alt="Table: Q&amp;A — Does the CSR come first? (service-consumer.key, service-consumer.csr, service-consumer.crt)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Does the CSR come first? -->
| File | Made by | With | Contains |
|---|---|---|---|
| `service-consumer.key` | **the service** (step 1) | random numbers | private key |
| `service-consumer.csr` | **the service** (step 2) | its own private key signs it | "I am CN=service-consumer, here is my public key" — a request only |
| `service-consumer.crt` | **the CA** (step 3) | `ca.key` signs it | same name and public key + SAN/EKU + issuer + validity + CA signature |

</details>

- **The CA never creates or sees the service's private key.** It gets the CSR and returns a
  certificate. This demo's script plays both roles on one machine; in real life the service
  generates its key locally and sends only the CSR to the CA.
- **The certificate holds the same public key as the CSR**; the CA adds its data and signature.
- **The CSR is temporary.** Renewal means a new CSR, usually with a new key.
- **The CA itself skips the CSR:** `-x509` generates the key and signs its own certificate in one
  step — that's what "self-signed" means.

So: **key → CSR → CA signs → certificate → keystore (key + certificate) and truststore (CA certificate).**

#### Q&A — What are `service-consumer.crt` and `service-consumer.key`?

**Q: What are `certs/out/service-consumer.crt` and `service-consumer.key`?**

**A:** The two halves of a `CN=service-consumer` identity as PEM text files: the certificate and its
private key. The scripts of both services write them, so the copy in `certs/out` comes from
whichever ran last:

- the consumer's script writes the identity in its main keystore,
  `service-consumer/src/main/resources/ssl/service-consumer-keystore.p12`;
- the producer's script writes the identity in its *test* keystore,
  `service-producer/src/test/resources/ssl/service-consumer-keystore.p12`, which
  `MtlsIntegrationTest` uses.

Both are `CN=service-consumer` certificates from the same CA, so either works with curl.
[Quick start](#quick-start) step 3 extracts the main keystore's identity.

**`service-consumer.crt` — the certificate (public):**

```
subject = CN=service-consumer, O=com.org      ← who it is
issuer  = CN=mTLS Demo Root CA, O=com.org     ← who signed it
valid   = 825 days
SAN     = DNS:service-consumer, DNS:localhost, IP:127.0.0.1
EKU     = TLS Web Server + TLS Web Client Authentication
CA:FALSE, Key Usage: Digital Signature, Key Encipherment
Public-Key: RSA 2048, signed sha256WithRSAEncryption
```

The consumer's public key plus its name, signed by the CA. Sent in clear in every handshake, safe
to share, proves nothing on its own (anyone can send a copy).

**`service-consumer.key` — the private key (secret):** RSA-2048, `-----BEGIN PRIVATE KEY-----`
(PKCS#8, unencrypted), file mode `-rw-------`. It signs `CertificateVerify` in the handshake, the
proof the certificate belongs to this service. Whoever has it can act as `service-consumer`.

They are one key pair: the public key in the certificate and the one derived from the private key
have the same hash.

```bash
cd certs/out
openssl x509 -in service-consumer.crt -pubkey -noout | openssl sha256
openssl pkey -in service-consumer.key -pubout | openssl sha256     # same value
openssl verify -CAfile ca.crt service-consumer.crt                 # OK
```

The JVM only reads the `.p12`; the PEM copies are for `curl --cert service-consumer.crt --key
service-consumer.key` and `openssl`. `certs/out/` is git-ignored, so `.key` and `ca.key` are never
committed.

> If `certs/out` is empty when one service's script runs, that script creates a **new CA** and only
> its own stores use it, so the other service and Keycloak no longer trust it. Run the other service's
> script and `keycloak/generate-certs.sh` too, and copy the new `ca.crt` to `insomnia-certs/`.

<a id="x509-certificate-anatomy"></a>
### <span style="color:hsl(300,70%,60%)">7.3 X.509 certificate anatomy</span>

**X.509** is the ITU-T standard that defines the format of a public-key certificate — a
data structure that binds a public key to an identity (the *subject*), signed by an
*issuer* (a CA), valid for a given period, and carrying extensions such as key usage and
subject alternative names. It's the certificate format used by TLS and, in this project,
by mTLS: every `.crt` file under `certs/out/` and every entry in a `.p12` store is an
X.509 certificate.

```
Certificate
├── TBSCertificate ("to be signed")
│   ├── Version                3 (v3)
│   ├── Serial number          02:C3:41:E1:…            unique per CA
│   ├── Signature algorithm    sha256WithRSAEncryption
│   ├── Issuer                 CN=mTLS Demo Root CA, O=com.org
│   ├── Validity               notBefore … notAfter      825 days
│   ├── Subject                CN=service-producer, O=com.org
│   ├── SubjectPublicKeyInfo   RSA 2048-bit public key
│   └── Extensions (v3)
│       ├── basicConstraints   critical, CA:FALSE
│       ├── keyUsage           critical, digitalSignature, keyEncipherment
│       ├── extendedKeyUsage   serverAuth, clientAuth
│       ├── subjectAltName     DNS:service-producer, DNS:localhost, IP:127.0.0.1
│       ├── subjectKeyIdentifier     hash of this cert's public key    (added by OpenSSL)
│       └── authorityKeyIdentifier   = issuer's subjectKeyIdentifier    (added by OpenSSL)
├── signatureAlgorithm         sha256WithRSAEncryption
└── signatureValue             CA's RSA signature over TBSCertificate
```

<img src="images/tables/README/x-509-certificate-anatomy.webp" width="700" alt="Table: X.509 certificate anatomy (basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, subjectKeyIdentifier / authorityKeyIdentifier)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: X.509 certificate anatomy -->
| Extension | Critical? | Meaning |
|---|---|---|
| `basicConstraints` | yes | `CA:FALSE` → this cert may not sign other certs. The CA has `CA:TRUE` |
| `keyUsage` | yes | Raw key operations: `digitalSignature` (sign handshake), `keyEncipherment` (legacy RSA key transport). CA: `keyCertSign, cRLSign` |
| `extendedKeyUsage` | no | Protocol roles: `serverAuth` = may be a TLS server, `clientAuth` = may be a TLS client. Both set so one identity works in both directions |
| `subjectAltName` | no | Names the cert is valid for — **used for hostname verification** |
| `subjectKeyIdentifier` / `authorityKeyIdentifier` | no | Key IDs that link a cert to its issuer's key, which helps path building when a CA has several keys. OpenSSL 3 adds both automatically; the scripts don't ask for them |

</details>

*Critical* = a validator that doesn't understand the extension must reject the cert.

<a id="path-validation"></a>
### <span style="color:hsl(165,80%,45%)">7.4 Certificate path validation (PKIX)</span>

What the JSSE [`TrustManager`][TrustManager] does with the chain the peer sends (RFC 5280):

<img src="images/diagrams/readme-13-certificate-path-validation-pkix.jpg" width="1000" alt="Certificate path validation (PKIX)">

<a id="hostname-verification"></a>
### <span style="color:hsl(45,80%,50%)">7.5 Hostname verification — SAN vs CN</span>

<img src="images/tables/README/hostname-verification-san-vs-cn.webp" width="700" alt="Table: Hostname verification — SAN vs CN (SAN (subjectAltName), CN (Common Name))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Hostname verification — SAN vs CN -->
| Field | Checked by | Question it answers |
|---|---|---|
| **SAN** (`subjectAltName`) | The **client** (consumer's Feign → JDK HttpClient, `curl`) | "Is this cert valid for the host I dialled?" — `https://localhost:8443` must match `DNS:localhost` |
| **CN** (Common Name) | Our **producer's** `ClientCertificateFilter` | "Which service is calling me?" — must be `service-consumer` |

</details>

The hostname belongs in the SAN. Browsers and curl's OpenSSL look there first, and browsers ignore
the CN completely. The JDK still falls back to the CN, but only when the certificate has **no** DNS
name in its SAN, which is never the case here.

#### Q&A — Does the certificate have a hostname?

**Q: Does the certificate have a hostname?**

**A:** Yes, the three service certificates do. The hostnames are in the **Subject Alternative Name
(SAN)** field. The CA certificate has no SAN at all.

<img src="images/tables/README/q-a-does-the-certificate-have-a-hostname.webp" width="700" alt="Table: Q&amp;A — Does the certificate have a hostname? (service-producer, service-consumer, service-unknown (test), mTLS Demo Root CA)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Does the certificate have a hostname? -->
| Certificate | Common Name (CN) | Hostnames it's valid for (SAN) |
|---|---|---|
| service-producer | `service-producer` | `service-producer`, `localhost`, `127.0.0.1` |
| service-consumer | `service-consumer` | `service-consumer`, `localhost`, `127.0.0.1` |
| service-unknown (test) | `service-unknown` | `service-unknown`, `localhost`, `127.0.0.1` |
| mTLS Demo Root CA | `mTLS Demo Root CA` | none |

</details>

The generate scripts set these with `subjectAltName=DNS:${name},DNS:localhost,IP:127.0.0.1`.

- **Clients check the SAN.** The consumer, curl and Insomnia each confirm that the host they called
  is listed in the producer's SAN. That's why both `https://localhost:8443` and
  `https://127.0.0.1:8443` work. Calling `https://myhost:8443` from Java fails with
  `No subject alternative DNS name matching myhost found` until `myhost` is added to the SAN and the
  certificate is reissued.
- **The CN isn't used as a hostname** in this project, because every service certificate has DNS names
  in its SAN. Here the CN only identifies the caller: the producer's filter compares the client certificate's CN with its allow-list.
- **The producer doesn't check hostnames on client certificates.** It checks the certificate chain
  (in the TLS handshake) and then the CN.
- **The CA has no hostname**, because it only signs certificates and never serves a site.
- **`DNS:service-producer`** comes into play if the services call each other by that name, for
  example on a Docker Compose or Kubernetes network.

Check any certificate yourself:

```bash
openssl pkcs12 -in service-producer/src/main/resources/ssl/service-producer-keystore.p12 \
  -passin pass:changeit -nokeys -clcerts | openssl x509 -noout -subject -ext subjectAltName
```

<a id="revocation"></a>
### <span style="color:hsl(260,60%,65%)">7.6 Revocation — CRL and OCSP</span>

A stolen key stays usable until its cert expires unless it can be **revoked**.

<img src="images/tables/README/revocation-crl-and-ocsp.webp" width="700" alt="Table: Revocation — CRL and OCSP (CRL (Certificate Revocation List), OCSP, OCSP stapling, Short-lived certs)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Revocation — CRL and OCSP -->
| Mechanism | How | Used here? |
|---|---|---|
| **CRL** (Certificate Revocation List) | CA publishes a signed list of revoked serials | No |
| **OCSP** | Client asks the CA's responder "is serial X still good?" | No |
| **OCSP stapling** | Server attaches a fresh OCSP response in the handshake | No |
| **Short-lived certs** | Certs valid for hours/days; no revocation needed | Recommended for production (cert-manager, SPIFFE) |

</details>

In this demo, "revoking" a service = regenerate the CA (run all three scripts) or remove the CN
from `mtls.allowed-client-cns`.

<a id="stores-and-formats"></a>
## <span style="color:hsl(30,80%,55%)">8. 🗄️ <a name="h-08-keystores-truststores-and-file-formats"><img src="images/icons/heading/README/08-keystores-truststores-and-file-formats.svg" height="36" align="middle" alt="Keystores, truststores and file formats"></a></span>

<a id="keystore-vs-truststore"></a>
### <span style="color:hsl(20,80%,58%)">8.1 Keystore vs truststore</span>

Same file format (PKCS#12); different **contents** and **role**.

<img src="images/tables/README/keystore-vs-truststore.webp" width="700" alt="Table: Keystore vs truststore (Answers, Contains, Secret?, JSSE component, Spring Boot)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Keystore vs truststore -->
| | Keystore | Truststore |
|---|---|---|
| Answers | *"Who am I?"* | *"Whom do I trust?"* |
| Contains | **PrivateKeyEntry**: own private key + own cert + chain (CA cert) | **trustedCertEntry**: CA certificate(s) only — no private keys |
| Secret? | **Yes** — possession = ability to impersonate the service | No, but tamper-sensitive: adding a CA = trusting everything it signs |
| JSSE component | [`KeyManager`][KeyManager] — picks cert, signs `CertificateVerify` | [`TrustManager`][TrustManager] — runs path validation (7.4) |
| Spring Boot | `spring.ssl.bundle.jks.<name>.keystore.*` + `key.alias` | `spring.ssl.bundle.jks.<name>.truststore.*` |

</details>

<img src="images/diagrams/readme-14-keystore-vs-truststore.jpg" width="1000" alt="Keystore vs truststore">

<img src="images/tables/README/file-role-entry-alias.webp" width="700" alt="Table: File, Role, Entry, Alias (service-producer/…/ssl/service-producer-keystore.p12, service-producer/…/ssl/truststore.p12, service-consumer/…/ssl/service-consumer-keystore.p12, service-consumer/…/ssl/truststore.p12)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| File | Role | Entry | Alias |
|---|---|---|---|
| `service-producer/…/ssl/service-producer-keystore.p12` | keystore | PrivateKeyEntry (key + leaf + CA) | `service-producer` |
| `service-producer/…/ssl/truststore.p12` | truststore | trustedCertEntry | `mtls-demo-ca` |
| `service-consumer/…/ssl/service-consumer-keystore.p12` | keystore | PrivateKeyEntry | `service-consumer` |
| `service-consumer/…/ssl/truststore.p12` | truststore | trustedCertEntry | `mtls-demo-ca` |

</details>

#### Q&A — Are `ca.key` and `ca.crt` inside the service keystores?

**Q: Are the CA key and certificate inside `service-consumer-keystore.p12` and
`service-producer-keystore.p12`?**

**A:** The CA **certificate** is; the CA **key** is not. Each keystore has one `PrivateKeyEntry`
(alias `service-consumer` / `service-producer`) with a chain of length 2:

<img src="images/tables/README/q-a-are-ca-key-and-ca-crt-inside-the-service-keyst.webp" width="700" alt="Table: Q&amp;A — Are ca.key and ca.crt inside the service keystores? (The service's own private key (RSA-2048), The service's own certificate (CN=service-…), CA certificate (CN=mTLS Demo Root CA, RSA-4096), CA private …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Are ca.key and ca.crt inside the service keystores? -->
| Inside each keystore | |
|---|---|
| The service's own private key (RSA-2048) | ✅ the only private key |
| The service's own certificate (`CN=service-…`) | ✅ its public key matches that private key |
| CA certificate (`CN=mTLS Demo Root CA`, RSA-4096) | ✅ second entry in the chain |
| **CA private key (`ca.key`)** | ❌ |

</details>

```bash
keytool -list -v -storepass changeit \
  -keystore service-consumer/src/main/resources/ssl/service-consumer-keystore.p12 \
  | grep -E 'Alias name|Entry type|chain length|^Owner|^Issuer'
```

- **The CA certificate is there** because `pkcs12 -export -certfile ca.crt` attaches it, so the
  service sends the whole chain `[leaf, CA]` in its `Certificate` message. It's public and not what
  creates trust: the peer trusts the CA because `ca.crt` is in **its own truststore**.
- **The CA key is not there** because whoever has it can sign a certificate for any name and both
  services would accept it. A service only needs its own private key to prove who it is; signing
  certificates is a one-time build step.
- **`ca.key` lives only in `certs/out/`** (git-ignored). Git tracks only the public
  `insomnia-certs/ca.crt`.
- **The store password (`changeit`)** encrypts the keystore file. It protects the service's private
  key; the certificates inside are public anyway.

<a id="keystore-truststore-identical"></a>
### <span style="color:hsl(45,80%,50%)">8.2 Are they identical? Can one be built from the other?</span>

**Same format, different contents, not interchangeable.** Both are password-protected PKCS#12
files, made with the same tools (`openssl`, `keytool`) and loaded by Spring Boot the same way. What
they hold is different.

**Why they look identical in `keytool -list -v`: same fields, different information.**

1. **Every certificate is an X.509 certificate.** `keytool -list -v` prints the same fields for any
   certificate: Owner, Issuer, fingerprints, key size, extensions. The field names match; the values
   under them differ.
2. **Part of the data really is identical.** The keystore lists two certificates, and the second one
   (`Certificate[2]`) is the CA. That's the same certificate as the truststore's only entry, with the
   same SHA-256 (`86:1A:4B:…:B3:82`).
3. **In `application.yml`, the `keystore:` and `truststore:` blocks have the same fields**
   (`location`, `password`, `type`). Spring Boot uses one class for both, so the block a file sits in
   decides whether it acts as a keystore or a truststore.

What differs, from the real listings of the consumer's pair:

<img src="images/tables/README/what-differs-from-the-real-listings-of-the-consume.webp" width="700" alt="Table: What differs, from the real listings of the consumer's pair (Entry type, Alias, Certificates, The service's own certificate (CN=service-consumer, not a CA, RSA 2048, valid for service-consumer, localhost, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What differs, from the real listings of the consumer's pair -->
| | `service-consumer-keystore.p12` | `truststore.p12` |
|---|---|---|
| Entry type | `PrivateKeyEntry` | `trustedCertEntry` |
| Alias | `service-consumer` | `mtls-demo-ca` |
| Certificates | 2 (the chain) | 1 |
| The service's own certificate (`CN=service-consumer`, not a CA, RSA 2048, valid for `service-consumer`, `localhost`, `127.0.0.1`) | ✅ present | ❌ absent |
| CA certificate (`CN=mTLS Demo Root CA`, a CA, RSA 4096) | ✅ as the second certificate | ✅ as the only entry, **identical** |
| Private key | ✅ 1, but `keytool -list` never prints it | ❌ none |
| Size | 4452 B | 1750 B |
| If it leaks | Anyone can impersonate the service | Nothing secret: public certificates only |

</details>

The private key is the key difference, and `keytool -list` doesn't show it. To see it, run
`openssl pkcs12 -info -noout -in <file> -passin pass:changeit`: the keystore shows one private-key
entry (`Shrouded Keybag`), the truststore shows none.

**Keystore → truststore: yes.** The keystore stores the full chain, CA certificate included
(`generate-certs.sh` packs it with `-certfile ca.crt`). Extract the CA and import it as a trusted
entry:

```bash
openssl pkcs12 -in service-consumer/src/main/resources/ssl/service-consumer-keystore.p12 \
  -passin pass:changeit -cacerts -nokeys -out ca-from-keystore.crt
keytool -importcert -noprompt -alias mtls-demo-ca -file ca-from-keystore.crt \
  -keystore my-truststore.p12 -storetype PKCS12 -storepass changeit
```

The result has the same CA fingerprint (`86:1A:4B:…:B3:82`) as the committed `truststore.p12`. This
only works because both services share one CA. A truststore must hold the **peer's** CA, and your
keystore only contains your own.

**Truststore → keystore: no.** A truststore holds only public certificates, and a keystore needs a
private key. To make a new keystore you need a new key pair plus a certificate signed by the CA,
which needs `ca.key`, and that's in no store. The generate scripts in section 4 do exactly that.

**Can the keystore double as the truststore? No.** A Java TrustManager built from a keystore
trusts only the *first* certificate of each key entry: the service's own leaf, not the CA behind
it. Tested with the committed stores against the producer's server chain:

<img src="images/tables/README/are-they-identical-can-one-be-built-from-the-other.webp" width="700" alt="Table: Are they identical? Can one be built from the other? (truststore.p12, service-consumer-keystore.p12, truststore rebuilt from the keystore (above))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Are they identical? Can one be built from the other? -->
| Store used as truststore | Trusts | Producer's chain |
|---|---|---|
| `truststore.p12` | `CN=mTLS Demo Root CA` | ✅ trusted |
| `service-consumer-keystore.p12` | `CN=service-consumer` (own leaf only) | ❌ `PKIX path building failed … unable to find valid certification path` |
| truststore rebuilt from the keystore (above) | `CN=mTLS Demo Root CA` | ✅ trusted |

</details>

One PKCS#12 file *could* hold both a key entry and a separate trusted CA entry, but keeping them
apart is the norm. The keystore is secret and per service. The truststore is public, and every
service that trusts the same CA can use the same one: the consumer's and producer's truststores
hold the same CA here.

<a id="pkcs12-internals"></a>
### <span style="color:hsl(80,80%,50%)">8.3 PKCS#12 internals — how a `.p12` is protected</span>

`openssl pkcs12 -info` on our files shows:

```
service-producer-keystore.p12
├── MAC: HMAC-SHA256, 2048 iterations, 8-byte salt          ← integrity of the whole file
├── Encrypted data (PBES2: PBKDF2-HMAC-SHA256 → AES-256-CBC, 2048 it.)
│   └── Certificate bags: service-producer.crt, ca.crt
└── Data
    └── Shrouded Keybag (PBES2: PBKDF2-HMAC-SHA256 → AES-256-CBC, 2048 it.)
        └── PKCS#8 private key                               ← encrypted at rest

truststore.p12  (created by keytool)
├── MAC: HMAC-SHA256, 10000 iterations, 20-byte salt
└── Encrypted data (PBES2: PBKDF2-HMAC-SHA256 → AES-256-CBC, 10000 it.)
    └── Certificate bag: ca.crt
```

<img src="images/diagrams/readme-15-pkcs-12-internals-how-a-p12-is-protected.jpg" width="1000" alt="PKCS#12 internals — how a .p12 is protected">

The same **PBES2 = PBKDF2 + AES-CBC** pattern protects Jasypt `ENC(...)` values (section 13).
The store password (`changeit`) is therefore the only thing protecting the private key at rest —
replace it for anything real.

<a id="file-formats"></a>
### <span style="color:hsl(300,70%,60%)">8.4 File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS</span>

<img src="images/tables/README/file-formats-pem-der-pkcs-1-8-10-12-jks.webp" width="860" alt="Table: File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS (ASN.1, DER, PEM, PKCS#1, PKCS#8, PKCS#10, PKCS#5 v2, PKCS#12 (.p12 / .pfx), JKS)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS -->
| Name | What it is | Where you meet it here |
|---|---|---|
| **ASN.1** | Abstract schema language all these structures are defined in | — |
| **DER** | Binary encoding of ASN.1 | inside everything below |
| **PEM** | Base64(DER) between `-----BEGIN …-----` / `-----END …-----` — text, copy-paste friendly | `certs/out/*.crt`, `*.key` (used by `curl`) |
| **PKCS#1** | RSA-only key format (`BEGIN RSA PRIVATE KEY`) | — |
| **PKCS#8** | Algorithm-agnostic private key (`BEGIN PRIVATE KEY`; encrypted variant `BEGIN ENCRYPTED PRIVATE KEY`) | `*.key`; inside `.p12` as shrouded keybag |
| **PKCS#10** | Certificate Signing Request (`BEGIN CERTIFICATE REQUEST`) | `*.csr` (temporary) |
| **PKCS#5 v2** | PBKDF2 + PBES2 password-based encryption | `.p12` protection, Jasypt |
| **PKCS#12** (`.p12` / `.pfx`) | Password-protected container of keys + certs; Java default keystore type since 9 | all `*.p12` |
| **JKS** | Legacy Java-proprietary keystore, weaker protection | not used (Spring's `jks` bundle prefix reads PKCS12 via `type: PKCS12`) |

</details>

<img src="images/diagrams/readme-16-file-formats-pem-der-pkcs-1-8-10-12-jks.jpg" width="1000" alt="File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS">

<a id="tcp-ip-model"></a>
## <span style="color:hsl(170,75%,48%)">9. 🌐 <a name="h-09-tcp-ip-model-how-a-tls-call-travels"><img src="images/icons/heading/README/09-tcp-ip-model-how-a-tls-call-travels.svg" height="36" align="middle" alt="TCP/IP model — how a TLS call travels"></a></span>

Every call in this project is HTTP inside TLS inside TCP inside IP. TLS protects only what it
wraps: the layers below it still carry addresses, ports and sizes in the clear. This section
follows one real mTLS call (`GET /api/v1/greetings/himansu?lang=fr` to the producer) down the
client's stack and back up the server's.

The byte counts come from one traced run ([14.1](#tls-handshake-trace)): curl 8.18 with OpenSSL 3.5,
the same TLS stack as Insomnia, against the producer on an early JDK 25. Two counts are larger today.
A request now carries an access token (about 0.9 KB; without one the producer answers `401`), and
JDK 27 adds a post-quantum key share to the ServerHello (about 1.2 KB instead of 122 bytes).

<p align="center">
  <img src="docs/images/tcp-ip-model.png" width="720" alt="TCP/IP model infographic: application, transport, internet and network interface layers, each with its PDU (data, segment, packet, frame and bits), the devices that work at it, and example protocols">
  <br><sub>Infographic: <i>reallabworkbook.com</i>. One correction: BGP is not a transport protocol. It is an
  application-layer routing protocol that runs over TCP port 179.</sub>
</p>

<a id="tcp-ip-layers"></a>
### <span style="color:hsl(20,80%,58%)">9.1 The four layers at a glance</span>

Each layer does one job and talks only to the layers directly above and below it. On the way
out, each layer wraps what it gets from above in its own header (**encapsulation**). On the way
in, each layer removes its header and passes the rest up (**decapsulation**).

<img src="images/tables/README/the-four-layers-at-a-glance.webp" width="860" alt="Table: The four layers at a glance (4, 3, 2, 1)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The four layers at a glance -->
| # | Layer | Job | Unit | Addressed by | In this call | Handled by |
|---|---|---|---|---|---|---|
| 4 | Application | What is said, and keeping it secret | HTTP message in TLS records | host name + path | HTTP/1.1 inside TLS 1.3 | The JVM: Spring MVC, Tomcat, JSSE [`SSLEngine`][SSLEngine] |
| 3 | Transport | Reliable, ordered bytes between two programs | Segment | Port | TCP, client port `43364` → `8443` | Linux kernel (TCP); Tomcat [`NioEndpoint`][NioEndpoint] owns the socket |
| 2 | Internet | Delivering packets between hosts | Packet | IP address | IPv6 `::1` → `::1` | Linux kernel (routing) |
| 1 | Network access (network interface) | Moving frames across one link | Frame | MAC address | Loopback `lo` (one machine) | Kernel driver; network card and switch between machines |

</details>

TLS has no layer of its own. It runs at the bottom of the application layer: to TCP and the
routers it is just application data on port 8443, and to HTTP it is a secure pipe. The
seven-layer OSI model — a reference model, not what the software implements — splits the same
work more finely, and TLS fits it only roughly:

<img src="images/tables/README/osi-layer-tcp-ip-layer-in-this-call.webp" width="700" alt="Table: OSI layer, TCP/IP layer, In this call (7 Application, 6 Presentation, 5 Session, 4 Transport, 3 Network, 2 Data link, 1 Physical)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| OSI layer | TCP/IP layer | In this call |
|---|---|---|
| 7 Application | 4 Application | HTTP request and JSON response |
| 6 Presentation | 4 Application | TLS record encryption (AES-256-GCM), X.509 certificates |
| 5 Session | 4 Application | TLS handshake, session tickets |
| 4 Transport | 3 Transport | TCP |
| 3 Network | 2 Internet | IPv6 (or IPv4) |
| 2 Data link | 1 Network access | Loopback here; Ethernet or Wi-Fi between machines |
| 1 Physical | 1 Network access | None on loopback; cable or radio between machines |

</details>

<a id="tcp-ip-application"></a>
### <span style="color:hsl(80,80%,50%)">9.2 Application layer — HTTP inside TLS</span>

The only layer the services' code sees. Two protocols share it:

- **HTTP/1.1** carries the request and the response. Curl offered HTTP/2 through ALPN
  (`ALPN: curl offers h2,http/1.1`). The producer has HTTP/2 off, so it ignored the offer and the
  call used HTTP/1.1.
- **TLS 1.3** first runs the handshake, which agrees on keys and proves identities
  ([10.5](#the-mtls-handshake)). Then its **record protocol** encrypts and authenticates every byte
  of HTTP.

What TLS does to curl's 110-byte request:

```
GET /api/v1/greetings/himansu?lang=fr HTTP/1.1\r\n   48 bytes
Host: localhost:8443\r\n                             22
User-Agent: curl/8.18.0\r\n                          25
Accept: */*\r\n                                      13
\r\n                                                  2
                                                    ───
                                                    110 bytes of HTTP
```

<img src="images/tables/README/application-layer-http-inside-tls.webp" width="700" alt="Table: Application layer — HTTP inside TLS (HTTP request, Inner content type: the record's real type (application_data), hidden inside the encryption, AES-256-GCM: the ciphertext is as long as the plaintext, plus a …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Application layer — HTTP inside TLS -->
| Step | Bytes added | Total |
|---|---|---|
| HTTP request | — | 110 |
| Inner content type: the record's real type (`application_data`), hidden inside the encryption | +1 | 111 |
| AES-256-GCM: the ciphertext is as long as the plaintext, plus a 16-byte authentication tag | +16 | 127, shown in the trace as `READ: TLSv1.2 application_data, length = 127` |
| Record header: type, legacy version `0x0303`, length | +5 | **132 bytes handed to TCP** |

</details>

The same +17 explains every encrypted record in the trace. The client's `Finished` is 52 bytes
(4-byte message header + 48-byte HMAC-SHA384) and arrives as a 69-byte record. Its
`CertificateVerify` is 264 bytes (header, signature scheme, length, 256-byte RSA-2048 signature)
and arrives as 281.

What TLS changes, and what it doesn't:

- **TLS checks the name in the URL, not the IP address the packets use.**
  `https://localhost:8443` travels over `::1` but is checked against the SAN `DNS:localhost`.
  `https://127.0.0.1:8443` is checked against `IP:127.0.0.1`. `https://[::1]:8443` reaches the
  same socket but fails with `curl: (60) SSL: no alternative certificate subject name matches
  target ipv6 address '::1'`, because the certificate doesn't list `::1`
  ([7.5](#hostname-verification)).
- **SNI goes out in clear.** The ClientHello's `server_name` extension names the host the client
  wants. Curl sends it for `localhost` but never for an IP address, so the `127.0.0.1` calls carry
  none. The producer has one certificate and ignores it (`no server name matchers` in the trace).
- **The ClientHello is 1,564 bytes** mostly because OpenSSL 3.5 also offers a post-quantum hybrid key
  share (`X25519MLKEM768`). The producer of this run didn't know it and picked `x25519`; on JDK 27 it
  picks the hybrid ([10.4](#negotiated-parameters)).
- **After the ServerHello, records are disguised.** Every encrypted record says
  `application_data` and TLS 1.2 in its header; the real type is inside. That's why the trace
  shows the client's certificate as `READ: TLSv1.2 application_data, length = 2576`.
- **TLS is per connection, not end to end.** Insomnia → consumer and consumer → producer are two
  TCP connections with two TLS sessions. The consumer decrypts the first, handles the request in
  plaintext, and encrypts again for the second.

Inside the JVM, Tomcat's [`SecureNioChannel`][SecureNioChannel] passes socket bytes to JSSE's [`SSLEngine`][SSLEngine] (`unwrap`
decrypts, `wrap` encrypts). [`Http11Processor`][Http11Processor] parses the decrypted HTTP, and Spring MVC calls the
controller. For the consumer's outbound call, the JDK [`HttpClient`][HttpClient] behind Feign plays the client
with its own `SSLEngine`.

<a id="tcp-ip-transport"></a>
### <span style="color:hsl(300,70%,60%)">9.3 Transport layer — TCP</span>

TCP turns packets into a **reliable, ordered byte stream** between two programs. TLS depends on
that: one lost or reordered byte breaks a record's authentication tag. That's why TLS runs on TCP;
datagram protocols use DTLS or QUIC instead.

- **Ports pick the program.** A connection is identified by the source and destination address
  and port. Curl reports this one as
  `Established connection to localhost (::1 port 8443) from ::1 port 43364`. Port 43364 is an
  ephemeral port picked by the client's kernel. Port 8443 is Tomcat's listening socket, which
  `ss -ltn` shows as `*:8443`: one socket for both IPv4 and IPv6.
- **The TCP handshake comes first.** The two kernels exchange `SYN`, `SYN-ACK` and `ACK` before
  any TLS byte is sent. Then Tomcat's threads take over: `https-jsse-nio-8443-Acceptor` accepts
  the connection, `…-Poller` waits until data arrives, and the `…-exec-N` workers run the TLS
  handshake and the request.
- **TCP has no message boundaries.** It moves bytes, not TLS records, so every record starts with
  a 5-byte header that holds its length (`curl -v` prints them as `[5 bytes data]`). One segment
  can carry several records, and one record can span several segments.
- **Segment size.** A segment's payload is capped by the MSS: the link's MTU minus the IP and TCP
  headers. On loopback (MTU 65536) every record here fits in one segment. Over Ethernet (MTU 1500,
  so under 1,460 bytes per segment) the producer's encrypted handshake flight needs three
  segments: 3,030 bytes of EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify
  and Finished.
- **Round trips.** On a new connection the first response costs three: the TCP handshake, the
  TLS 1.3 handshake, then the HTTP request and response. TLS 1.2 needs one more. A reused
  (keep-alive) connection skips the first two.
- **Closing.** Each side sends a TLS `close_notify` alert (the 19-byte record at the end of the
  trace), then TCP closes the connection with `FIN` and `ACK`.

<a id="tcp-ip-internet"></a>
### <span style="color:hsl(165,80%,45%)">9.4 Internet layer — IP</span>

IP delivers packets from one host address to another, router by router. It knows nothing about
ports, TLS or HTTP.

- **Addresses.** Curl resolved `localhost` to `::1` and `127.0.0.1` and tried IPv6 first
  (`Trying [::1]:8443...`). So the producer sees the client as `0:0:0:0:0:0:0:1`, for example in
  Tomcat's log of a failed handshake. Insomnia's *mTLS as service-unknown* folder calls
  `127.0.0.1:8443`, which is IPv4.
- **Routing.** Both addresses are local: `ip route get 127.0.0.1` answers
  `local 127.0.0.1 dev lo`, so the packets never leave the kernel. Between machines, the sender
  hands each packet to its default gateway, and every router forwards it by destination address
  and lowers its TTL (IPv6: hop limit) by one.
- **Header.** IPv6 adds 40 bytes (IPv4: 20) holding the source and destination address and the
  type of the payload (6 = TCP). The 132-byte TLS record plus a 32-byte TCP header becomes a
  204-byte IPv6 packet.
- **TLS doesn't trust IP.** Addresses can be spoofed and routes hijacked, which is exactly the
  threat TLS answers: whoever receives the packets still has to prove it holds the certificate's
  private key (`CertificateVerify`). With mTLS the client has to prove it too, and the producer
  authorizes by certificate CN, never by source address.
- **Not encrypted.** Source and destination addresses stay readable for every router on the path.

<a id="tcp-ip-network-access"></a>
### <span style="color:hsl(45,80%,50%)">9.5 Network access layer — loopback, Ethernet, Wi-Fi</span>

This layer moves frames across a single link, physical or virtual, between MAC addresses.

- **Here: loopback.** Client and services run on one machine, so frames go through the kernel's
  loopback device `lo` (MTU 65536). No network card, no cable, no address lookup.
- **Between machines**, for example consumer and producer on two hosts: the kernel looks up the
  MAC address of the next hop (ARP for IPv4, Neighbor Discovery for IPv6), wraps the packet in an
  Ethernet frame (14-byte header, 4-byte checksum, MTU 1500) or a Wi-Fi frame, and the network
  card sends it. Switches forward frames by MAC address.
- **Containers** use the same layers, virtually: a Docker container's traffic crosses a virtual
  Ethernet pair (`veth`) and a Linux bridge.
- **Local only.** MAC addresses are replaced at every router, so they never cross the internet.
  Wi-Fi encryption (WPA2, WPA3) protects only the hop between device and access point; TLS
  protects the whole connection.

<a id="tcp-ip-one-call"></a>
### <span style="color:hsl(260,60%,65%)">9.6 One mTLS call through all four layers</span>

`{…}` marks encrypted messages. Sizes are plaintext bytes from the run.

<img src="images/diagrams/readme-17-one-mtls-call-through-all-four-layers.jpg" width="1000" alt="One mTLS call through all four layers">

`curl -v` prints the layers in order (trimmed; `>` is sent, `<` is received):

```
* Host localhost:8443 was resolved.
* IPv6: ::1                                                ← 2 Internet: candidate addresses
* IPv4: 127.0.0.1
*   Trying [::1]:8443...                                   ← 3 Transport: TCP connect over IPv6
* ALPN: curl offers h2,http/1.1                            ← 4 Application: TLS starts
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
* TLSv1.3 (IN), TLS handshake, Server hello (2):
* TLSv1.3 (IN), TLS handshake, Request CERT (13):          ← the producer asks for a client cert
* TLSv1.3 (OUT), TLS handshake, Certificate (11):
} [2559 bytes data]                                        ← our client certificate chain
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS  ← JDK 27 producer: X25519MLKEM768
* ALPN: server did not agree on a protocol. Uses default.  ← so HTTP/1.1
*   subjectAltName: "localhost" matches cert's "localhost" ← host name checked against the SAN
* Established connection to localhost (::1 port 8443) from ::1 port 43364
> GET /api/v1/greetings/himansu?lang=fr HTTP/1.1           ← 4 Application: HTTP, inside TLS
< HTTP/1.1 200
```

Curl prints the connection's addresses and ports only after the handshake, but the TCP
connection has been open since `Trying`. The consumer's call to the producer goes through the
same four layers, with the consumer's JDK [`HttpClient`][HttpClient] in curl's place.

<a id="tcp-ip-encapsulation"></a>
### <span style="color:hsl(0,70%,60%)">9.7 Encapsulation byte by byte</span>

The HTTP request from 9.6 on its way down curl's stack and back up the producer's:

<img src="images/diagrams/readme-18-encapsulation-byte-by-byte.jpg" width="870" alt="Encapsulation byte by byte">

<img src="images/tables/README/encapsulation-byte-by-byte.webp" width="700" alt="Table: Encapsulation byte by byte (HTTP, TLS, TCP, IP, Network access)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Encapsulation byte by byte -->
| Layer | Adds | What the header holds (this call) | Size so far |
|---|---|---|---|
| HTTP | — | `GET /api/v1/greetings/himansu?lang=fr HTTP/1.1` and three headers | 110 B |
| TLS | 1-byte inner type, 16-byte GCM tag, 5-byte record header | Type `application_data`, version `0x0303`, length 127. Everything else is ciphertext | 132 B |
| TCP | 20-byte header + 12 bytes of options (Linux adds timestamps) | Ports `43364 → 8443`, sequence and acknowledgment numbers, flags, window | 164 B |
| IP | 40-byte IPv6 header (IPv4: 20) | `::1 → ::1`, next header 6 (TCP), hop limit | 204 B |
| Network access | Loopback: never leaves the kernel. Ethernet: 14-byte header + 4-byte checksum | MAC addresses, EtherType `0x86DD` (IPv6) | 222 B on Ethernet |

</details>

Only 110 of the 222 bytes on an Ethernet wire are the request itself, and an observer can read
none of those 110.

<a id="tcp-ip-debugging"></a>
### <span style="color:hsl(193,80%,58%)">9.8 What each layer reveals, and how each one fails</span>

<img src="images/tables/README/what-each-layer-reveals-and-how-each-one-fails.webp" width="860" alt="Table: What each layer reveals, and how each one fails (4 Application — HTTP, 4 Application — TLS, 3 Transport — TCP, 2 Internet — IP, 1 Network access)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What each layer reveals, and how each one fails -->
| Layer | An on-path observer sees | Typical failure → error | Look with |
|---|---|---|---|
| 4 Application — HTTP | Nothing: method, path, headers and body are encrypted | `401` (no or invalid token), `403` (CN not allow-listed, or scope missing), `404`, `502` from the consumer | `curl -v` (`>` and `<` lines), service logs |
| 4 Application — TLS | The whole ClientHello (SNI, offered cipher suites, ALPN), then only record types and sizes. TLS 1.2 would also show both certificates | Untrusted server certificate or name not in the SAN → curl `60`; no client certificate → alert `certificate_required`, curl `56`; wrong `.p12` passphrase → curl `58` | `openssl s_client` ([14](#inspecting-the-material)), `-Ptls-debug` ([14.1](#tls-handshake-trace)), Insomnia's Timeline ([19.5](#insomnia-troubleshooting)) |
| 3 Transport — TCP | Ports, sequence numbers, timing, sizes | Nothing listening on the port: the kernel answers `SYN` with `RST`, so `Connection refused` (curl `7`). A firewall drops the `SYN`: timeout (curl `28`) | `ss -ltnp 'sport = :8443'`, `ss -tn` |
| 2 Internet — IP | Source and destination addresses | `Network is unreachable`, `No route to host` (curl `7`) | `ip addr`, `ip route get 127.0.0.1`, `ping` |
| 1 Network access | MAC addresses, on the local link only | Link down, Wi-Fi dropped; only between machines | `ip link`, `ethtool` |

</details>

To see all four layers of real packets at once, capture the loopback interface with
`sudo tcpdump -i lo -nn 'tcp port 8443'` or Wireshark. The IP and TCP headers are in clear,
followed by TLS records whose contents stop being readable after the ServerHello.

<a id="tls-protocol"></a>
## <span style="color:hsl(200,80%,55%)">10. 🔐 <a name="h-10-tls-protocol"><img src="images/icons/heading/README/10-tls-protocol.svg" height="36" align="middle" alt="TLS protocol"></a></span>

TLS sits between HTTP and TCP ([section 9](#tcp-ip-model)). This section covers what happens inside it.

<a id="tls-layers"></a>
### <span style="color:hsl(20,80%,58%)">10.1 TLS layers — handshake and record protocol</span>

<img src="images/diagrams/readme-19-tls-layers-handshake-and-record-protocol.jpg" width="637" alt="TLS layers — handshake and record protocol">

- **Handshake** runs once per connection: agrees on parameters, authenticates both sides, derives keys.
- **Record layer** then carries every byte (HTTP included) as encrypted, authenticated records.
- **HTTPS** is simply HTTP carried over TLS.

<a id="tls12-vs-tls13"></a>
### <span style="color:hsl(80,80%,50%)">10.2 TLS 1.2 vs TLS 1.3</span>

Both are enabled (`enabled-protocols: TLSv1.3,TLSv1.2`); TLS 1.3 is preferred and is what the
services negotiate. TLS 1.1 and below are refused.

<img src="images/tables/README/tls-1-2-vs-tls-1-3.webp" width="700" alt="Table: TLS 1.2 vs TLS 1.3 (Round trips before data, Key exchange, Handshake encryption, Cipher modes, RSA signature, Key derivation, Suite naming)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: TLS 1.2 vs TLS 1.3 -->
| | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Round trips before data | 2-RTT | **1-RTT** |
| Key exchange | RSA key transport *or* (EC)DHE | **(EC)DHE only** — forward secrecy mandatory |
| Handshake encryption | Certificates sent **in clear** | Everything after `ServerHello` **encrypted** (certs hidden from observers) |
| Cipher modes | CBC, GCM, … (many weak options) | **AEAD only** (AES-GCM, ChaCha20-Poly1305) |
| RSA signature | PKCS#1 v1.5 allowed | **RSA-PSS** required |
| Key derivation | PRF | HKDF with a clear key schedule |
| Suite naming | `ECDHE-RSA-AES256-GCM-SHA384` (kx + auth + cipher + hash) | `TLS_AES_256_GCM_SHA384` (cipher + hash only; kx/auth negotiated separately) |

</details>

<a id="cipher-suites"></a>
### <span style="color:hsl(300,70%,60%)">10.3 Cipher suite anatomy</span>

```
TLS 1.3:   TLS _ AES_256_GCM _ SHA384
                  │             └── hash for HKDF key schedule + transcript
                  └── AEAD record cipher (AES, 256-bit key, GCM mode)
           key exchange   → negotiated via "supported_groups"      (X25519MLKEM768 on JDK 27)
           authentication → negotiated via "signature_algorithms"  (rsa_pss_rsae_sha256)

TLS 1.2:   ECDHE - RSA - AES256-GCM - SHA384
             │      │        │          └── PRF hash
             │      │        └── record cipher
             │      └── authentication (server's RSA cert signs)
             └── key exchange (ephemeral ECDH)
```

<a id="negotiated-parameters"></a>
### <span style="color:hsl(165,80%,45%)">10.4 What this project actually negotiates</span>

Verified with `openssl s_client` (OpenSSL 3.5) and `-Djavax.net.debug=ssl:handshake` on the
consumer, both services on JDK 27. JDK 26, and JDK 25 before its October 2026 update, give the same
results except the key exchange group: they don't implement the post-quantum hybrid
`X25519MLKEM768`, so both columns negotiate plain `x25519` there. JDK 25.0.5 and later have it and
negotiate `X25519MLKEM768` like JDK 27 (checked on 25.0.5.1).

<img src="images/tables/README/what-this-project-actually-negotiates.webp" width="860" alt="Table: What this project actually negotiates (Protocol, Cipher suite, Key exchange group, Server signature, Client signature (CertificateVerify), Server key, Client CAs requested by producer, TLS 1.1 attempt)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What this project actually negotiates -->
| Parameter | Consumer (JDK) → Producer | `openssl s_client` → Producer | `-tls1_2` forced |
|---|---|---|---|
| Protocol | **TLSv1.3** | TLSv1.3 | TLSv1.2 |
| Cipher suite | `TLS_AES_256_GCM_SHA384` | `TLS_AES_256_GCM_SHA384` | `ECDHE-RSA-AES256-GCM-SHA384` |
| Key exchange group | `X25519MLKEM768` | X25519MLKEM768 | X25519 (253 bits) — the hybrid group is TLS 1.3 only |
| Server signature | `rsa_pss_rsae_sha256` | `rsa_pss_rsae_sha256` | `rsa_pss_rsae_sha256` (signs `ServerKeyExchange`) |
| Client signature (`CertificateVerify`) | `rsa_pss_rsae_sha256` | — | — |
| Server key | RSA 2048 | RSA 2048 | RSA 2048 |
| Client CAs requested by producer | `certificate_authorities` extension: `CN=mTLS Demo Root CA, O=com.org` | `CN=mTLS Demo Root CA, O=com.org` | same |
| TLS 1.1 attempt | — | refused — alert 70 `protocol_version` | — |

</details>

<a id="the-mtls-handshake"></a>
### <span style="color:hsl(45,80%,50%)">10.5 The mTLS handshake step by step (TLS 1.3)</span>

<img src="images/diagrams/readme-20-the-mtls-handshake-step-by-step-tls-1-3.jpg" width="1000" alt="The mTLS handshake step by step (TLS 1.3)">

<img src="images/tables/README/the-mtls-handshake-step-by-step-tls-1-3.webp" width="860" alt="Table: The mTLS handshake step by step (TLS 1.3) (1–2, 3, 4, 5–6, 7, 8–10, 11–12)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The mTLS handshake step by step (TLS 1.3) -->
| Step | Message | Why it matters |
|---|---|---|
| 1–2 | Hello messages + key shares | Agree on TLS 1.3 and `TLS_AES_256_GCM_SHA384`; exchange ephemeral key shares (X25519MLKEM768 on JDK 27: X25519 plus post-quantum ML-KEM-768). HKDF turns the shared secret into the traffic keys ([10.6](#key-schedule)) |
| 3 | EncryptedExtensions | First encrypted message — rest of handshake hidden from observers |
| 4 | **CertificateRequest** | Sent only because `client-auth: need`; lists acceptable CA names from the producer truststore |
| 5–6 | Server Certificate + **CertificateVerify** | Cert is public; the signature proves the producer holds the private key *in this specific handshake*. The consumer checks the chain ([7.4](#path-validation)) and the host name ([7.5](#hostname-verification)) |
| 7 | Server Finished | HMAC over all messages — detects any tampering with the handshake |
| 8–10 | Client Certificate + CertificateVerify + Finished | The "mutual" in mTLS — same proof, other direction. The producer checks no host name, because a client has none to match |
| 11–12 | Application data | HTTP inside AES-256-GCM records. Only now can the producer check the CN and the token ([section 11](#authn-vs-authz)) |

</details>

<a id="key-schedule"></a>
### <span style="color:hsl(260,60%,65%)">10.6 TLS 1.3 key schedule</span>

<img src="images/diagrams/readme-21-tls-1-3-key-schedule.jpg" width="1000" alt="TLS 1.3 key schedule">

Every traffic secret is mixed with a **transcript hash**, the hash of all messages so far. The keys are
therefore bound to the exact handshake that produced them: if a message is altered on the way, the two
sides derive different keys and the handshake fails.

<a id="tls-alerts"></a>
### <span style="color:hsl(0,70%,60%)">10.7 TLS alerts and what they mean</span>

<img src="images/tables/README/tls-alerts-and-what-they-mean.webp" width="860" alt="Table: TLS alerts and what they mean (Client sends no cert to producer, Client cert not signed by the demo CA (e.g. self-signed rogue), Consumer truststore lacks producer's CA, Host not in SAN, Expired cert, TLS 1.1 …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: TLS alerts and what they mean -->
| Situation | Alert | What you see |
|---|---|---|
| Client sends no cert to producer | TLS 1.3: `certificate_required` (116) · TLS 1.2: `bad_certificate` (42) | `curl: (56) … tlsv13 alert certificate required` · Java [`SSLHandshakeException`][SSLHandshakeException] → consumer `502` |
| Client cert not signed by the demo CA (e.g. self-signed rogue) | `certificate_unknown` (46), JSSE's alert for any PKIX failure | `curl: (56) … alert certificate unknown` |
| Consumer truststore lacks producer's CA | consumer aborts with `certificate_unknown` (46) | `(certificate_unknown) PKIX path building failed … unable to find valid certification path to requested target` → `502` |
| Host not in SAN | client aborts | `No subject alternative DNS name matching … found` / `No subject alternative names matching IP address …` |
| Expired cert | `certificate_expired` (45) | [`CertificateExpiredException`][CertificateExpiredException] |
| TLS 1.1 offered | `protocol_version` (70) | `tlsv1 alert protocol version` |
| Tampered record | `bad_record_mac` (20) | connection reset |
| CA-trusted cert, CN not allow-listed | *(no alert — TLS succeeded)* | HTTP `403` |

</details>

<a id="authn-vs-authz"></a>
## <span style="color:hsl(120,60%,45%)">11. 🧷 <a name="h-11-authentication-vs-authorization"><img src="images/icons/heading/README/11-authentication-vs-authorization.svg" height="36" align="middle" alt="Authentication vs authorization"></a></span>

mTLS answers **"who are you?"** (authentication). It does **not** answer **"may you do this?"**
(authorization). Any certificate signed by the CA passes TLS, so the producer adds more gates behind
it. A request has to pass all four, in this order:

<img src="images/diagrams/readme-22-authentication-vs-authorization.jpg" width="794" alt="Authentication vs authorization">

<img src="images/tables/README/authentication-vs-authorization.webp" width="700" alt="Table: Authentication vs authorization (Authentication (TLS), Authorization (HTTP), Authentication + authorization (OAuth 2.0))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Authentication vs authorization -->
| Layer | Mechanism | Config | Failure |
|---|---|---|---|
| Authentication (TLS) | Path validation against truststore | `server.ssl.client-auth: need`, truststore | Handshake alert |
| Authorization (HTTP) | CN extracted via [`LdapName`][LdapName] from `jakarta.servlet.request.X509Certificate` | `mtls.allowed-client-cns` | `403` |
| Authentication + authorization (OAuth 2.0) | Keycloak JWT: signature by `kid`, `iss`, `exp`, `aud`, binding to the client certificate; then scope `greetings.read` | `spring.security.oauth2.resourceserver.jwt.*`, `SecurityConfig` | `401` / `403` |

</details>

The certificate says which machine connected; the token says which OAuth client is calling and
what it may do. [Section 20](#oauth2) walks through the token side.

<a id="spring-ssl-wiring"></a>
## <span style="color:hsl(30,80%,55%)">12. 🌱 <a name="h-12-how-spring-boot-wires-tls-ssl-bundles-jsse"><img src="images/icons/heading/README/12-how-spring-boot-wires-tls-ssl-bundles-jsse.svg" height="36" align="middle" alt="How Spring Boot wires TLS (SSL bundles → JSSE)"></a></span>

Java's TLS implementation is **JSSE** (`javax.net.ssl`). Spring Boot's **SSL bundles** load the
stores once and hand a ready [`SSLContext`][SSLContext] to both the embedded server and HTTP clients.

<img src="images/diagrams/readme-23-how-spring-boot-wires-tls-ssl-bundles-jsse.jpg" width="908" alt="How Spring Boot wires TLS (SSL bundles → JSSE)">

`service-consumer` uses its bundle three times: for Tomcat on `:9443`, for the Feign client that calls
the producer, and for the client that fetches tokens from Keycloak. `service-producer` uses its bundle
only for Tomcat, with `client-auth: need`. Spring Cloud OpenFeign itself has no SSL-bundle support, so
the consumer supplies its own [`feign.Client`][Client]
([consumer README](service-consumer/README.md#how-the-consumer-does-mutual-tls)). When exactly the
files are read is in the consumer's [12.4](service-consumer/README.md#qa-stores-at-startup).

<img src="images/tables/README/how-spring-boot-wires-tls-ssl-bundles-jsse.webp" width="700" alt="Table: How Spring Boot wires TLS (SSL bundles → JSSE) (spring.ssl.bundle.jks..keystore.location/password/type, spring.ssl.bundle.jks..key.alias, spring.ssl.bundle.jks..truststore.*, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How Spring Boot wires TLS (SSL bundles → JSSE) -->
| Config | Effect |
|---|---|
| `spring.ssl.bundle.jks.<n>.keystore.location/password/type` | Load identity store |
| `spring.ssl.bundle.jks.<n>.key.alias` | Which PrivateKeyEntry to use |
| `spring.ssl.bundle.jks.<n>.truststore.*` | Load trust anchors |
| `spring.ssl.bundle.jks.<n>.options.enabled-protocols` | Restrict TLS versions |
| `server.ssl.bundle` | Server uses this bundle |
| `server.ssl.client-auth` | `none` / `want` (ask, don't require) / **`need`** (require) |

</details>

#### Q&A — IntelliJ says `key` is not expected here. Is it in the wrong place?

**Q: IntelliJ flags `key:` under `spring.ssl.bundle.jks.service-producer` as not expected here. Is
`key` in the right place, and does anything need fixing in IntelliJ?**

**A:** `key` is in the right place, and nothing needs fixing. `key.alias` sits directly under the
bundle name, next to `keystore`, `truststore` and `options`:

```yaml
spring:
  ssl:
    bundle:
      jks:
        service-producer:            # bundle name
          key:
            alias: service-producer  # which PrivateKeyEntry of the keystore to use
          keystore: …
          truststore: …
          options: …
```

- **Spring Boot's classes say so.** In Spring Boot 4.1.2, `JksSslBundleProperties` extends
  `SslBundleProperties`, whose `getKey()` returns a `Key` with `alias` and `password`
  (`key.password` is for a key entry whose password differs from the store's).
- **Binding it proves it.** Loading this `application.yml` with Spring Boot's own `Binder` and
  building the bundle with `PropertiesSslBundle` gave:

  <img src="images/tables/README/q-a-intellij-says-key-is-not-expected-here-is-it-i.webp" width="700" alt="Table: Q&amp;A — IntelliJ says key is not expected here. Is it in the wrong place? (The YAML as it is, Same path, alias set to nope, key moved under keystore:)">

  <details><summary>Table as text (to search, copy and use the links)</summary>

  <!-- title: Q&A — IntelliJ says key is not expected here. Is it in the wrong place? -->
  | Case | `key.alias` Boot read | Result |
  |---|---|---|
  | The YAML as it is | `service-producer` | `SSLContext` built with that key |
  | Same path, alias set to `nope` | `nope` | `Keystore does not contain alias 'nope'` |
  | `key` moved under `keystore:` | `null` | `SSLContext` built, the alias silently ignored |

  </details>

  The second row shows that Spring Boot reads the alias from exactly this path. The third row is
  the real trap: a misplaced property raises no error, and it only "works" because the keystore
  holds a single key.
- **Why IntelliJ warns.** Spring Boot's configuration metadata describes `spring.ssl.bundle.jks`
  only as a `Map<String, JksSslBundleProperties>`, so the IDE has to inspect that class itself.
  `keystore` and `truststore` are declared on it; `key`, `options`, `protocol` and
  `reload-on-update` are inherited from `SslBundleProperties`. The IDE most likely misses the
  inherited ones (IntelliJ IDEA 2026.2, as of 2026).
- **What to do.** Ignore the warning, or put the cursor on `key`, press Alt+Enter and pick a
  "Suppress for…" option. Avoid "Disable inspection", which also hides real typos, and don't move
  `key` to quiet the IDE.

<a id="secrets-at-rest"></a>
## <span style="color:hsl(240,80%,65%)">13. 🔑 <a name="h-13-secrets-at-rest-jasypt-enc"><img src="images/icons/heading/README/13-secrets-at-rest-jasypt-enc.svg" height="36" align="middle" alt="Secrets at rest — Jasypt ENC(...)"></a></span>

The producer's DB password is stored as `ENC(<base64>)` in `application.yml` and decrypted in
memory at startup with a master key from `JASYPT_ENCRYPTOR_PASSWORD`. Algorithm
`PBEWITHHMACSHA512ANDAES_256` = **PBKDF2-HMAC-SHA512 (1000 it.) → AES-256-CBC**.

<img src="images/diagrams/readme-24-secrets-at-rest-jasypt-enc.jpg" width="1000" alt="Secrets at rest — Jasypt ENC(...)">

The [producer README](service-producer/README.md#encrypted-db-password) has the details: how Jasypt
hooks into Spring's `Environment`, the byte layout, salt vs IV, rotation, and the commands to
[encrypt and decrypt a value](service-producer/README.md#encrypt-decrypt-a-value) yourself.
If `JASYPT_ENCRYPTOR_PASSWORD` is unset **or** wrong, startup aborts with the same
`Failed to bind properties under 'spring.datasource.password'` error; see
[troubleshooting](service-producer/README.md#jasypt-troubleshooting).

<img src="images/tables/README/secrets-at-rest-jasypt-enc.webp" width="700" alt="Table: Secrets at rest — Jasypt ENC(...) (Password in git, CI logs, container images, config dumps, Cheap offline guessing (salt + iterations))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Secrets at rest — Jasypt ENC(...) -->
| Protects | Doesn't protect |
|---|---|
| Password in git, CI logs, container images, config dumps | Attacker who also has the master key |
| Cheap offline guessing (salt + iterations) | Heap dump of the running JVM |

</details>

<a id="jasypt-symmetric"></a>
### <span style="color:hsl(20,80%,58%)">13.1 Is Jasypt symmetric? — Jasypt vs mTLS</span>

**Yes.** Jasypt's two-way mode is password-based encryption (PBE): the same master password
encrypts and decrypts. Anyone who has it can read the DB password, which is why it lives in an
environment variable and not in git.

Jasypt also has a one-way mode for hashing passwords. That isn't encryption at all, because it
can't be reversed.

Compared with the mTLS part of this project:

<img src="images/tables/README/compared-with-the-mtls-part-of-this-project.webp" width="700" alt="Table: Compared with the mTLS part of this project (Keys, Crypto, Who can decrypt)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Compared with the mTLS part of this project -->
| | Jasypt `ENC(...)` | mTLS |
|---|---|---|
| Keys | One shared secret (the master password) | A key pair per service: private key kept secret, public key in the certificate |
| Crypto | Symmetric only (AES-256-CBC) | Asymmetric (RSA, ECDHE) to prove identity and agree a key, then symmetric (AES-256-GCM) for the data |
| Who can decrypt | Anyone holding the master password | Only the two ends of that connection |

</details>

<a id="inspecting-the-material"></a>
## <span style="color:hsl(193,80%,58%)">14. 🔍 <a name="h-14-inspecting-and-debugging"><img src="images/icons/heading/README/14-inspecting-and-debugging.svg" height="36" align="middle" alt="Inspecting and debugging"></a></span>

```bash
# certificate details (subject, issuer, SAN, EKU, validity)
openssl x509 -in certs/out/service-producer.crt -noout -text

# verify a leaf chains to the CA
openssl verify -CAfile certs/out/ca.crt certs/out/service-consumer.crt

# list store entries (PrivateKeyEntry vs trustedCertEntry)
keytool -list -v -keystore service-producer/src/main/resources/ssl/service-producer-keystore.p12 -storepass changeit
keytool -list -v -keystore service-producer/src/main/resources/ssl/truststore.p12 -storepass changeit

# how a .p12 is protected (PBES2 / PBKDF2 / AES-256-CBC / MAC)
openssl pkcs12 -info -noout -in service-producer/src/main/resources/ssl/service-producer-keystore.p12 -passin pass:changeit

# watch a real mTLS handshake: protocol, cipher, key share, requested CA names
openssl s_client -connect localhost:8443 -CAfile certs/out/ca.crt \
  -cert certs/out/service-consumer.crt -key certs/out/service-consumer.key </dev/null

# force TLS 1.2 / prove TLS 1.1 is refused
openssl s_client -tls1_2 -connect localhost:8443 -CAfile certs/out/ca.crt \
  -cert certs/out/service-consumer.crt -key certs/out/service-consumer.key </dev/null
openssl s_client -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' -connect localhost:8443 </dev/null

# JSSE handshake trace from the Java side
java -Djavax.net.debug=ssl:handshake -jar service-consumer/target/service-consumer-0.0.1-SNAPSHOT.jar
```

<a id="tls-handshake-trace"></a>
### <span style="color:hsl(210,80%,60%)">14.1 Server-side TLS handshake trace</span>

Insomnia's **Timeline** shows the client's side of a handshake ([19.5](#insomnia-troubleshooting)).
For the server's side, turn on the JDK's TLS trace. Tomcat doesn't parse handshake messages: its
connector hands the bytes to the JDK's JSSE [`SSLEngine`][SSLEngine]. Tomcat's own loggers report at most that
a handshake failed (first row of the table below). The messages themselves come from JSSE, and its
switch is the JVM system property `javax.net.debug`. The JDK reads it once at startup, so it has
no effect in `application.yml`, and changing it needs a restart.

```bash
# Maven: the tls-debug profile (root pom) adds -Djavax.net.debug=ssl:handshake to the app's JVM
JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key mvn -pl service-producer spring-boot:run -Ptls-debug
mvn -pl service-consumer spring-boot:run -Ptls-debug

# Jar: the trace goes to stderr, so it can be written to its own file
JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key java -Djavax.net.debug=ssl:handshake \
  -jar service-producer/target/service-producer-0.0.1-SNAPSHOT.jar 2> handshake.log
```

In an IDE, add `-Djavax.net.debug=ssl:handshake` to the run configuration's VM options.

<img src="images/tables/README/server-side-tls-handshake-trace.webp" width="700" alt="Table: Server-side TLS handshake trace (Failed handshakes only, Short timeline, Full trace (-Ptls-debug))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Server-side TLS handshake trace -->
| Want | Set | Output |
|---|---|---|
| Failed handshakes only | `logging.level.org.apache.tomcat.util.net.NioEndpoint.handshake: debug` (a normal logging level; works in `application.yml`) | One entry per failed handshake: client IP and port, and the [`SSLHandshakeException`][SSLHandshakeException] |
| Short timeline | JVM `-Djavax.net.debug` (empty value) and `logging.level.javax.net.ssl: debug` | One line per handshake step, in the normal log format. The message contents are dropped |
| Full trace (`-Ptls-debug`) | JVM `-Djavax.net.debug=ssl:handshake` | Every handshake message with all its fields, on stderr (not through Logback). About 850 lines per new connection, plus about 5,000 at startup |

</details>

A successful mTLS call to the producer (from Insomnia or curl), reduced to the message headlines
(recorded on a JDK 25 update from before October 2026):

```
Consuming ClientHello handshake message             ← cipher suites and groups the client offers
Negotiated protocol version: TLSv1.3
use cipher suite TLS_AES_256_GCM_SHA384
Produced ServerHello handshake message              ← key_share: x25519 (JDK 27: X25519MLKEM768)
Produced EncryptedExtensions message
Produced CertificateRequest message                 ← client-auth: need
Produced server Certificate message
Produced server CertificateVerify handshake message
Produced server Finished handshake message
Consuming client Certificate handshake message      ← "subject": "O=com.org, CN=service-consumer"
Found trusted certificate
Consuming CertificateVerify handshake message
Consuming client Finished handshake message
Produced NewSessionTicket stateless post-handshake message
```

Without a client certificate, the client's `Certificate` message is empty and the producer aborts
the handshake:

```
Consuming client Certificate handshake message      ← "certificate_list": [ ]
Fatal (CERTIFICATE_REQUIRED): Empty client certificate chain
```

Reading the trace:

- `Consuming ClientHello` means this JVM is the server, so the call came in from a client such as
  Insomnia. On the consumer, `Produced ClientHello` is its own call to the producer.
- One handshake moves across several `https-jsse-nio-…-exec-N` threads. Follow the message order,
  not the thread name.
- `WARNING … Unsupported signature scheme` and `Ignore impact of unsupported extension` are
  harmless. The client offers algorithms that JSSE skips.
- A trace appears only for a new TLS connection. A request sent on a reused connection has no
  handshake.
- Use `ssl:handshake`, not `all`. `-Djavax.net.debug=all` also dumps decrypted records, so HTTP
  headers and bodies end up in the log.

<a id="production-hardening"></a>
## <span style="color:hsl(0,75%,60%)">15. 🏭 <a name="h-15-production-hardening-checklist"><img src="images/icons/heading/README/15-production-hardening-checklist.svg" height="36" align="middle" alt="Production hardening checklist"></a></span>

<img src="images/tables/README/production-hardening-checklist.webp" width="671" alt="Table: Production hardening checklist (CA, Cert lifetime, Revocation, Stores, Hot reload, Protocols, Authorization, Jasypt master key, Inbound to consumer, Keycloak, Client secrets, Access tokens, Token endpoint over …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Production hardening checklist -->
| Area | Demo | Production |
|---|---|---|
| CA | Self-signed root, key on disk | Offline root + online intermediate; HSM/KMS-backed (Vault PKI, AWS Private CA, cert-manager) |
| Cert lifetime | 825 days | Hours–days, automated rotation (SPIFFE/SPIRE, cert-manager) |
| Revocation | None | Short-lived certs or OCSP stapling |
| Stores | Committed `.p12`, password `changeit` | Mounted from secret manager (`SSL_KEYSTORE_LOCATION=file:/…`), strong passwords |
| Hot reload | Off (classpath stores) | File-based stores + `spring.ssl.bundle.jks.*.reload-on-update: true` |
| Protocols | TLS 1.3 + 1.2 | TLS 1.3 only if all peers support it |
| Authorization | CN allow-list filter | Spring Security `x509()` → roles, or SPIFFE IDs in SAN URI |
| Jasypt master key | Documented demo value | Injected from secret store; rotate; or replace with Vault/KMS-managed secrets |
| Inbound to consumer | One-way TLS + bearer token (`hello.read`) | Same, behind an API gateway; or mTLS |
| Keycloak | `start-dev`: HTTP, H2 inside the container, admin `admin` / `admin` | `start` with HTTPS, PostgreSQL, real admin credentials, realm managed as code (keycloak-config-cli, Terraform) |
| Client secrets | `insomnia-client`, `untrusted-client`, `service-producer`, `mtls-admin`: in the realm file and the Insomnia environment. `service-consumer` has none: mTLS client authentication (RFC 8705, [20.10](#oauth2-rfc8705)) | From a secret manager; or no shared secret at all: `tls_client_auth` as for `service-consumer`, or `private_key_jwt` |
| Access tokens | 5 minutes. `service-consumer`'s are bound to its certificate (RFC 8705, `cnf.x5t#S256`), and the producer accepts only bound tokens | Bound tokens for every machine client; DPoP (RFC 9449) for clients without a certificate or behind a TLS-terminating proxy |
| Token endpoint over TLS | HTTPS with client certificate on `localhost:8543` for `service-consumer`; plain HTTP on `localhost:8180` for discovery, JWKS and the secret-based clients | HTTPS only, one listener with `https-client-auth=request`; the services trust Keycloak's CA |
| TLS termination | Tomcat terminates TLS, so the producer sees the client certificate itself | A gateway or mesh in front must forward the verified client certificate, and the service must accept it only from that proxy; otherwise certificate-bound tokens can't be checked |

</details>

<a id="glossary"></a>
## <span style="color:hsl(260,60%,65%)">16. 📖 <a name="h-16-glossary"><img src="images/icons/heading/README/16-glossary.svg" height="36" align="middle" alt="Glossary"></a></span>

<img src="images/tables/README/glossary.webp" width="671" alt="Table: Glossary (AEAD, AES, aud / azp / iss / exp, CA, CBC, Certificate-bound token, Client credentials grant, CN, cnf, CSPRNG, CSR, DPoP, ECDHE, EKU, Forward secrecy, GCM, HKDF, HMAC, Introspection, IV, JSSE, JWK / …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Glossary -->
| Term | Meaning |
|---|---|
| **AEAD** | Authenticated Encryption with Associated Data — encrypt + integrity-protect in one operation (AES-GCM) |
| **AES** | Advanced Encryption Standard — 128-bit block symmetric cipher |
| **aud / azp / iss / exp** | JWT claims: audience (which API the token is for) / authorized party (the OAuth client) / issuer / expiry time |
| **CA** | Certificate Authority — signs certificates |
| **CBC** | Cipher Block Chaining — block cipher mode needing an IV and padding |
| **Certificate-bound token** | Access token accepted only over mutual TLS made with the certificate it was issued to; it carries that certificate's thumbprint in `cnf.x5t#S256` (RFC 8705) |
| **Client credentials grant** | OAuth 2.0 grant where a client trades its own credentials (id and secret, or a client certificate with `tls_client_auth`) for an access token; no user involved |
| **CN** | Common Name — attribute in a certificate subject |
| **cnf** | JWT confirmation claim (RFC 7800): the key a token is bound to. Its member `x5t#S256` is the base64url SHA-256 hash of a DER certificate (RFC 8705) |
| **CSPRNG** | Cryptographically Secure Pseudo-Random Number Generator |
| **CSR** | Certificate Signing Request (PKCS#10) |
| **DPoP** | Demonstrating Proof of Possession (RFC 9449): binds a token to a key the client proves with a signed JWT on every request; `cnf.jkt` in the token |
| **ECDHE** | Elliptic-Curve Diffie-Hellman Ephemeral — key agreement with fresh keys per session |
| **EKU** | Extended Key Usage — `serverAuth`, `clientAuth`, … |
| **Forward secrecy** | Compromise of long-term keys doesn't expose past sessions |
| **GCM** | Galois/Counter Mode — AEAD mode for AES |
| **HKDF** | HMAC-based Key Derivation Function (TLS 1.3 key schedule) |
| **HMAC** | Hash-based Message Authentication Code |
| **Introspection** | Asking the authorization server whether a token is active (RFC 7662) instead of validating it locally |
| **IV** | Initialisation Vector — random, public per-encryption input for CBC |
| **JSSE** | Java Secure Socket Extension — Java's TLS implementation |
| **JWK / JWKS** | JSON Web Key / Key Set — public keys published by the issuer, each with a `kid` |
| **JWS / JWT** | JSON Web Signature / JSON Web Token — `header.payload.signature`, Base64URL-encoded |
| **KDF** | Key Derivation Function |
| **Keycloak / realm** | Open-source identity and access management server / an isolated set of clients, users and keys in it |
| **kid** | Key ID in a JWT header; names the JWKS key that verifies the signature |
| **ML-KEM** | Module-Lattice Key Encapsulation Mechanism (FIPS 203), post-quantum. `X25519MLKEM768` pairs ML-KEM-768 with X25519, so the TLS keys stay safe if either one holds |
| **mTLS** | Mutual TLS — both client and server present certificates |
| **Nonce** | Number used once — must never repeat under the same key |
| **OAuth 2.0** | Authorization framework: clients get access tokens from an authorization server and send them to resource servers |
| **OCSP / CRL** | Online status check / list of revoked certificates |
| **OIDC** | OpenID Connect — identity layer on OAuth 2.0 (ID tokens, userinfo, discovery) |
| **PBE / PBES2 / PBKDF2** | Password-Based Encryption scheme / its v2 scheme / its key-derivation function (PKCS#5) |
| **PEM / DER** | Base64 text / binary encodings of ASN.1 structures |
| **PKCS#8 / #10 / #12** | Private-key format / CSR format / keystore container |
| **PKI** | Public Key Infrastructure |
| **PKIX** | X.509 path-validation profile (RFC 5280) |
| **PSS** | Probabilistic Signature Scheme — randomized RSA signature padding |
| **Resource server** | API that accepts access tokens (both services here) |
| **RSA** | Rivest-Shamir-Adleman public-key algorithm |
| **Salt** | Random, public input to a KDF so equal passwords give different keys |
| **SAN** | Subject Alternative Name — hostnames/IPs a cert is valid for |
| **Scope** | Permission named in a token (`greetings.read`); Spring maps it to authority `SCOPE_greetings.read` |
| **Service account** | Hidden Keycloak user standing for a client in the client credentials grant; the token's `sub` |
| **SHA-2** | SHA-256/384/512 hash family |
| **SSL bundle** | Spring Boot abstraction grouping keystore + truststore + options |
| **tls_client_auth** | Client authentication by a CA-issued certificate whose subject the authorization server has registered for the client (RFC 8705 §2.1) |
| **Truststore / keystore** | Store of trusted CA certs / store of own private key + cert |
| **X25519** | ECDH on Curve25519 |
| **X.509** | Certificate format standard |

</details>

<a id="quick-start"></a>
## <span style="color:hsl(120,60%,45%)">17. 🚀 <a name="h-17-quick-start"><img src="images/icons/heading/README/17-quick-start.svg" height="36" align="middle" alt="Quick start"></a></span>

<img src="images/tables/README/quick-start.webp" width="700" alt="Table: Quick start (JDK 27+, Maven 3.9+, com.org.llm:super-pom:1.2.2 in ~/.m2, Docker, curl, jq, OpenSSL, keytool (ships with the JDK))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Quick start -->
| Prerequisite | Why |
|---|---|
| JDK 27+ | `maven.compiler.release` is 27 (from super-pom) |
| Maven 3.9+ | Enforced by super-pom |
| `com.org.llm:super-pom:1.2.2` in `~/.m2` | Parent POM; not on Maven Central (section 3) |
| Docker | PostgreSQL and Keycloak via `docker compose`; Testcontainers during the build's tests |
| `curl`, `jq`, OpenSSL, `keytool` (ships with the JDK) | Calling the services; reading token responses; PEM extraction; cert scripts |

</details>

```bash
# 1. PostgreSQL 19 on :5432, shared by all projects (this one uses the schema mtls), and Keycloak 26.8 on :8180 (HTTP) and :8543 (HTTPS + client certificate);
#    imports realm mtls-demo; ~30 s
docker compose -f docker-compose.postgres.yml up -d --wait
docker compose up -d --wait

# 2. Build, test and install the modules into ~/.m2: step 4 runs each service from its own folder,
#    which reads oauth-jwt from there. The Testcontainers test needs Docker; -DskipTests skips the tests
mvn clean install

# 3. PEM files for curl. certs/out/ is git-ignored, so a fresh clone has none.
#    Extract them from the committed stores (the stores are left untouched):
mkdir -p certs/out
keytool -exportcert -rfc -alias mtls-demo-ca -storepass changeit \
  -keystore service-consumer/src/main/resources/ssl/truststore.p12 -file certs/out/ca.crt
openssl pkcs12 -passin pass:changeit -clcerts -nokeys \
  -in service-consumer/src/main/resources/ssl/service-consumer-keystore.p12 -out certs/out/service-consumer.crt
openssl pkcs12 -passin pass:changeit -nocerts -nodes \
  -in service-consumer/src/main/resources/ssl/service-consumer-keystore.p12 -out certs/out/service-consumer.key
openssl pkcs12 -passin pass:changeit -clcerts -nokeys \
  -in service-producer/src/test/resources/ssl/service-unknown-keystore.p12 -out certs/out/service-unknown.crt
openssl pkcs12 -passin pass:changeit -nocerts -nodes \
  -in service-producer/src/test/resources/ssl/service-unknown-keystore.p12 -out certs/out/service-unknown.key

# 4. Run: one terminal each, from the repo root
cd service-producer && JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key mvn spring-boot:run
cd service-consumer && mvn spring-boot:run

# 5. Get an access token (client credentials) and call the consumer; it gets its own token from
#    Keycloak's mTLS endpoint, bound to its certificate (RFC 8705), and calls the producer over mTLS
#    with the same certificate
TOKEN=$(curl -s -d grant_type=client_credentials -d client_id=insomnia-client \
  -d client_secret=insomnia-client-secret \
  http://localhost:8180/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
curl --cacert certs/out/ca.crt -H "Authorization: Bearer $TOKEN" \
  "https://localhost:9443/api/v1/hello/himansu?lang=fr"
# {"consumer":"service-consumer","callerClientId":"insomnia-client","upstream":{"message":"Bonjour, himansu !",
#  "language":"fr","servedBy":"service-producer","callerCn":"service-consumer","callerClientId":"service-consumer","timestamp":"…"}}

# 6. Stop PostgreSQL and Keycloak when done (add -v to also delete the database volume)
docker compose down
```

- **Running from an IDE:** add `JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key` to the
  `ProducerApplication` run configuration's environment variables. Without it, startup fails with
  `Failed to bind properties under 'spring.datasource.password'`.
- Instead of step 3 you can run the generate scripts (section 4). That also fills `certs/out`,
  but it creates a new CA and re-issues every committed store, Keycloak's included.
- The extracted PEMs include no `ca.key`. If you run a generate script later, it creates a new CA,
  so run **all three** scripts.
- The consumer has no client secret to configure: it logs in to Keycloak on `:8543` with its
  keystore ([20.10](#oauth2-rfc8705)).
- Without the token, step 5 answers `401`. More token calls (`401` vs `403`, straight to the
  producer, every Keycloak endpoint) are in [section 20](#oauth2).
- More calls to try (`403`, `404`, handshake failure) are in the
  [producer README](service-producer/README.md#running-locally), or in the
  [Insomnia collection](#insomnia). In Insomnia, add `insomnia-certs/ca.crt` as the CA certificate
  **before** sending anything ([19.2](#insomnia-ca-certificate)).

<a id="logs-in-splunk"></a>
### <span style="color:hsl(100,80%,45%)">Logs in Splunk</span>

Every application writes its log to the console as text, and as JSON to its own file in the folder `logs`, for example `logs/service-consumer.log`. Splunk can collect these files and make them searchable. The code doesn't know about Splunk.

Splunk starts only when you accept its [General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). If you do, copy `.env.example` to `.env` and remove the `#` before the two settings. Then:

```bash
docker compose up -d splunk        # the first start takes a minute or two
docker compose rm -sfv splunk      # stop it and delete what it has collected
```

Open http://localhost:8000 (`admin` / `observability`), choose "Search & Reporting" and search for `index=services`, or for one application with `index=services service=service-consumer`. `index=services level=ERROR` shows only the errors.

Splunk reads the folder `logs` of this repo. `mvn spring-boot:run` always writes there; in all other cases, start the applications in the main folder of the repo, or set `LOG_DIR`. All `learning-*` projects use port 8000 for Splunk, so run it for one project at a time. [learning-observability](https://github.com/himnay/learning-observability#9-logs-in-splunk) explains how it works, and how it is done in production.

<a id="maven-commands"></a>
## <span style="color:hsl(30,80%,55%)">18. 🔨 <a name="h-18-maven-commands"><img src="images/icons/heading/README/18-maven-commands.svg" height="36" align="middle" alt="Maven commands"></a></span>

<img src="images/tables/README/maven-commands.webp" width="860" alt="Table: Maven commands (mvn verify, mvn install, mvn -pl oauth-jwt verify, mvn package -DskipTests, JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key mvn -pl service-producer spring-boot:run, mvn -pl service-consumer …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Maven commands -->
| Command | What it does |
|---|---|
| `mvn verify` | Build all three modules, run unit + Testcontainers integration tests (Docker required) |
| `mvn install` | `verify`, then put every module and the parent POM into `~/.m2`. Needed before commands that build one service on its own (`-pl service-…` without `-am`, or `mvn` inside a service folder): they read `oauth-jwt` from there |
| `mvn -pl oauth-jwt verify` | Token-validation unit tests only (`KidJwtDecoderTest`, `CertificateBoundTokenValidatorTest`); no Docker, no Keycloak |
| `mvn package -DskipTests` | Build the jars only; no Docker needed |
| `JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key mvn -pl service-producer spring-boot:run` | Run the producer from the repo root |
| `mvn -pl service-consumer spring-boot:run` | Run the consumer from the repo root |
| `JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key mvn -pl service-producer spring-boot:run -Ptls-debug` | Run the producer with a full TLS handshake trace on stderr ([14.1](#tls-handshake-trace)). Works the same for the consumer |
| `mvn -Psecurity-scan verify` | OWASP dependency check (profile from super-pom; reads `NVD_API_KEY`, which dependency-check strongly recommends setting) |
| `mvn -Pmutation-test test` | PIT mutation testing (profile from super-pom) |

</details>

`MtlsIntegrationTest` ends in `Test`, so Surefire runs it in the `test` phase. That means
`mvn test` and `mvn package` need Docker too, unless you pass `-DskipTests`.

A service built on its own takes `oauth-jwt` from `~/.m2`. If that copy, or the parent POM next to
it, is older than the code, Maven warns `The POM for com.org.mtls:oauth-jwt:jar:0.0.1-SNAPSHOT is
invalid, transitive dependencies (if any) will not be available`, and the build then misses the
Auth0 libraries (`cannot access com.auth0.jwt.JWTCreator`). Run `mvn install` once, or build with
`-am` (`mvn -pl service-producer -am verify`) so `oauth-jwt` comes from the same reactor.

<a id="insomnia"></a>
## <span style="color:hsl(275,80%,58%)">19. 🧪 <a name="h-19-insomnia-collection"><img src="images/icons/heading/README/19-insomnia-collection.svg" height="36" align="middle" alt="Insomnia collection"></a></span>

Insomnia never imports certificates. Its importer only carries workspaces, folders, requests and
environments. So after importing, set up the certificates **once**, before calling any API.
Otherwise every request fails TLS verification.

Tokens need no setup: requests that need one chain to a token request in the Keycloak folders
and fetch it themselves ([20.8](#oauth2-insomnia)). Keycloak only has to be running
(`docker compose up -d`).

<img src="images/diagrams/readme-25-insomnia-collection.jpg" width="1000" alt="Insomnia collection">

<a id="insomnia-import"></a>
### <span style="color:hsl(20,80%,58%)">19.1 Import the collection</span>

In Insomnia, choose **Import** and pick [`insomnia-collection.json`](insomnia-collection.json) from the
repo root. It creates the **learning-mtls** collection with a *Base Environment* (service URLs,
`keycloakUrl` and `keycloakMtlsUrl`, `realm`, client ids and secrets, and the chained token variables) and ten folders
([19.4](#insomnia-folders)).

<a id="insomnia-ca-certificate"></a>
### <span style="color:hsl(80,80%,50%)">19.2 Add the CA certificate — before calling any API</span>

Both services, and Keycloak's HTTPS port `8543`, use certificates signed by the private
**mTLS Demo Root CA**. Insomnia doesn't
trust that CA, so without it every request fails with
`SSL peer certificate or SSH remote key was not OK`.

The CA certificate is [`insomnia-certs/ca.crt`](insomnia-certs/ca.crt). It is public and contains
no private key.

1. Open the **learning-mtls** collection.
2. In the sidebar, click **Certificates** (next to *Cookies*). This opens *Manage Certificates*.
3. Click **Add CA Certificate** and select `<repo>/insomnia-certs/ca.crt`.
4. Make sure the CA certificate is **enabled**.
5. Test it: start the consumer and send **GET — Consumer Health**. You should get `200`.

Check that the file matches the CA in the committed truststores. The two SHA-256 fingerprints must
be identical (`86:1A:4B:…:B3:82` for the committed demo CA):

```bash
openssl x509 -in insomnia-certs/ca.crt -noout -fingerprint -sha256
keytool -list -v -storepass changeit \
  -keystore service-consumer/src/main/resources/ssl/truststore.p12 | grep SHA256
```

If the file is missing, or the CA was regenerated with the scripts in section 4, export it again
from a truststore:

```bash
mkdir -p insomnia-certs
keytool -exportcert -rfc -alias mtls-demo-ca -storepass changeit \
  -keystore service-consumer/src/main/resources/ssl/truststore.p12 -file insomnia-certs/ca.crt
```

The CA certificate alone is enough for the *service-consumer* folder: `:9443` doesn't ask for a
client certificate. **The producer on `:8443` also needs [19.3](#insomnia-client-certificates).**
With only the CA certificate, producer requests fail with `Failure when receiving data from the peer`.

<a id="insomnia-client-certificates"></a>
### <span style="color:hsl(300,70%,60%)">19.3 Add the client certificates — required for producer calls</span>

The producer requires a client certificate (`client-auth: need`). **The CA certificate from 19.2
is not enough for `:8443`.** If no client certificate is configured for the host, Insomnia sends
an empty certificate. The producer then rejects the handshake and Insomnia shows
`Failure when receiving data from the peer`. Keycloak's `:8543` asks for one too: that certificate
is how `service-consumer` logs in ([20.10](#oauth2-rfc8705)).

In the same *Manage Certificates* dialog, click **Add Client Certificate** three times and use the
**PFX or PKCS12** tab. `<repo>` is the absolute path of your clone.

<img src="images/tables/README/add-the-client-certificates-required-for-producer.webp" width="860" alt="Table: Add the client certificates — required for producer calls (localhost:8443, 127.0.0.1:8443, localhost:8543)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Add the client certificates — required for producer calls -->
| Host (exactly this) | File | Passphrase | Used by folder | Acts as |
|---|---|---|---|---|
| `localhost:8443` | `<repo>/service-consumer/src/main/resources/ssl/service-consumer-keystore.p12` | `changeit` | *mTLS as service-consumer* | `CN=service-consumer`: allowed |
| `127.0.0.1:8443` | `<repo>/service-producer/src/test/resources/ssl/service-unknown-keystore.p12` | `changeit` | *mTLS as service-unknown* | `CN=service-unknown`: trusted CA, not allow-listed |
| `localhost:8543` | `<repo>/service-consumer/src/main/resources/ssl/service-consumer-keystore.p12`, the same file as for `localhost:8443` | `changeit` | *Keycloak — 2.* `service-consumer` token, *Keycloak — 4.* introspection as `service-consumer` | `CN=service-consumer`: logs in with `tls_client_auth`; `consumerToken` is bound to this certificate |

</details>

**Use the same file for `localhost:8543` and `localhost:8443`.** Keycloak binds `consumerToken` to
the certificate of the token request, and the producer accepts the token only from that certificate.
The producer's test keystore has `CN=service-consumer` as well, but it is another key pair: a token
fetched with one of them gets `401` when the producer sees the other.

Insomnia picks the client certificate by host, and the producer's certificate is valid for both
`localhost` and `127.0.0.1` (SAN). So one running producer shows both outcomes: allowed via
`localhost`, forbidden via `127.0.0.1`. Insomnia's libcurl uses OpenSSL 3.5, which reads the
committed PKCS#12 stores directly, so client certificates need no PEM conversion.

Check it after adding both:

<img src="images/tables/README/check-it-after-adding-both.webp" width="700" alt="Table: Check it after adding both (mTLS as service-consumer → GET — Greeting (fr), mTLS as service-unknown → GET — Producer Health, mTLS as service-unknown → GET — Greeting with a valid token (403 Forbidden))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Check it after adding both -->
| Folder → request | Expected |
|---|---|
| *mTLS as service-consumer* → **GET — Greeting (fr)** | `200`, `callerCn` and `callerClientId` = `service-consumer` |
| *mTLS as service-unknown* → **GET — Producer Health** | `200`: health skips the CN check |
| *mTLS as service-unknown* → **GET — Greeting with a valid token (403 Forbidden)** | `403`. This is intended: the certificate is from the trusted CA, but its CN isn't on the producer's allow-list. The valid token doesn't help: the CN check runs first |

</details>

For successful greeting calls, use the *mTLS as service-consumer* folder (`localhost:8443`).

<a id="insomnia-folders"></a>
### <span style="color:hsl(165,80%,45%)">19.4 Folders and expected results</span>

<img src="images/tables/README/folders-and-expected-results.webp" width="860" alt="Table: Folders and expected results (service-consumer — one-way TLS + bearer token, service-producer — mTLS as service-consumer + bearer token, service-producer — mTLS as service-unknown, service-producer — no client …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Folders and expected results -->
| Folder | Host | Client certificate | Token | Shows |
|---|---|---|---|---|
| service-consumer — one-way TLS + bearer token | `localhost:9443` | none needed | `helloToken` | `200` with `callerClientId` and `upstream.callerCn`, upstream `404`, OAuth 2.0 tab, actuator, RFC 9728 metadata |
| service-producer — mTLS as service-consumer + bearer token | `localhost:8443` | `service-consumer-keystore.p12` | `consumerToken`, bound to that certificate | `200`, `404` problem detail, actuator, RFC 9728 metadata |
| service-producer — mTLS as service-unknown | `127.0.0.1:8443` | `service-unknown-keystore.p12` | `consumerToken` | `403` despite a valid token (health `200`, info `403`) |
| service-producer — no client certificate | `localhost:8443` | disable it first | — | TLS alert `certificate_required` |
| OAuth 2.0 — rejected tokens | both | as above | none, wrong `aud`, forged, not certificate-bound | `401` with `WWW-Authenticate` |
| Keycloak — 1. … 5. | `localhost:8180`; `localhost:8543` for `service-consumer` | none (HTTP); the consumer keystore on `:8543` | `adminToken` etc. | discovery, every grant, introspection, revocation, Admin REST API ([20.8](#oauth2-insomnia)) |

</details>

<a id="insomnia-troubleshooting"></a>
### <span style="color:hsl(0,70%,60%)">19.5 Troubleshooting</span>

<img src="images/tables/README/troubleshooting.webp" width="720" alt="Table: Troubleshooting (SSL peer certificate or SSH remote key was not OK, Failure when receiving data from the peer on :8443, Problem with the local SSL certificate, Couldn't connect to server, 403 from the producer …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Troubleshooting -->
| Insomnia error | Cause | Fix |
|---|---|---|
| `SSL peer certificate or SSH remote key was not OK` | No CA certificate, disabled, or a different CA (curl error 60) | 19.2: add `insomnia-certs/ca.crt`, enable it, compare fingerprints |
| `Failure when receiving data from the peer` on `:8443` | No client certificate for this host. Usually only the CA certificate from 19.2 is configured. Insomnia sent an empty certificate and the producer aborted the handshake with `certificate_required` (curl 56) | 19.3: add the client certificate for exactly `localhost:8443` / `127.0.0.1:8443` |
| `Problem with the local SSL certificate` | Wrong passphrase or path for the `.p12` file (curl 58) | Passphrase is `changeit`; re-select the file |
| `Couldn't connect to server` | Service not running (curl 7) | Start the producer (`:8443`) / consumer (`:9443`) |
| `403` from the producer via `localhost` | The `localhost:8443` entry points at the wrong `.p12` | Use `service-consumer-keystore.p12` for `localhost:8443` |
| `401` with `WWW-Authenticate: Bearer error="invalid_token"` | Token missing, expired, for another `aud`, signed by a key not in Keycloak's JWKS (e.g. Keycloak was recreated, so its keys changed), or, at the producer, not certificate-bound | Read `error_description`. Re-send the token request in *Keycloak — 2.*; the chained variables pick up the new response |
| Producer `401`, `x5t#S256 of the client certificate does not match the cnf claim` | `localhost:8543` and `localhost:8443` use different client certificates | 19.3: the same `service-consumer-keystore.p12` for both hosts, then re-send the `service-consumer` token request |
| `401` `invalid_client` from the `service-consumer` token request | No client certificate for exactly `localhost:8543`, or one whose subject isn't `O=com.org,CN=service-consumer` | 19.3: add the consumer keystore for `localhost:8543` |
| `Couldn't connect to server` on `:8180`, or a template error naming a token request | Keycloak not running, so a chained token request failed | `docker compose up -d --wait` |
| `500` from a service for every token | The service can't reach Keycloak to download the JWKS | Start Keycloak; check `OAUTH_ISSUER_URI` |

</details>

To see where a request failed, open the response's **Timeline** tab. For a producer request with
only the CA certificate configured, it shows:

<img src="images/tables/README/timeline-line-meaning.webp" width="700" alt="Table: Timeline line, Meaning (SSL certificate verify ok, TLS handshake, Request CERT (13), (OUT), TLS handshake, Certificate (11) with no (OUT) … CERT verify (15) after it, tlsv13 alert certificate required)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Timeline line | Meaning |
|---|---|
| `SSL certificate verify ok` | The CA certificate works (19.2 is done) |
| `TLS handshake, Request CERT (13)` | The producer asks for a client certificate |
| `(OUT), TLS handshake, Certificate (11)` with no `(OUT) … CERT verify (15)` after it | No client certificate matched the host, so Insomnia sent an empty one |
| `tlsv13 alert certificate required` | The producer rejected the handshake. Add the client certificates (19.3) |

</details>

The Timeline shows only the client's side. To see the producer's side of the same handshake,
restart the producer with the `tls-debug` profile ([14.1](#tls-handshake-trace)). With no client
certificate configured, its trace shows `Fatal (CERTIFICATE_REQUIRED): Empty client certificate chain`.

<a id="oauth2"></a>
## <span style="color:hsl(45,85%,55%)">20. 🎫 <a name="h-20-oauth-2-0-with-keycloak-client-credentials"><img src="images/icons/heading/README/20-oauth-2-0-with-keycloak-client-credentials.svg" height="36" align="middle" alt="OAuth 2.0 with Keycloak — client credentials"></a></span>

mTLS proves which **machine** holds the other end of the connection. OAuth 2.0 adds a second,
independent credential inside the HTTP request: an **access token** from Keycloak that says which
**client** is calling and what it may do (its **scope**). The producer wants both. The consumer
wants a token from its own callers. For the consumer's calls, RFC 8705 ties the two credentials
together ([20.10](#oauth2-rfc8705)).

<a id="oauth2-two-layers"></a>
### <span style="color:hsl(20,80%,58%)">20.1 Two credentials per call</span>

<img src="images/diagrams/readme-26-two-credentials-per-call.jpg" width="1000" alt="Two credentials per call">

Both services check tokens with Keycloak's public keys (JWKS), downloaded on the first token and then
cached. The consumer also keeps its own token until about a minute before it expires, so most calls
skip both trips to Keycloak.

The producer checks, in this order:

<img src="images/tables/README/the-producer-checks-in-this-order.webp" width="700" alt="Table: The producer checks, in this order (1, 2, 3, 4, 5, 6)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The producer checks, in this order -->
| # | Check | Where | Failure |
|---|---|---|---|
| 1 | Client certificate chains to the demo CA | Tomcat, `client-auth: need` | TLS alert, no HTTP response |
| 2 | Certificate CN is allow-listed | `ClientCertificateFilter`, ordered **before** Spring Security | `403` |
| 3 | Bearer token present; signature valid for the key its `kid` names; `iss`; `exp` | `KidJwtDecoder` ([20.6](#oauth2-kid)) | `401` |
| 4 | `aud` contains `service-producer` | `KidJwtDecoder` | `401` |
| 5 | `cnf.x5t#S256` is the SHA-256 thumbprint of the client certificate (RFC 8705) | `CertificateBoundTokenValidator`, run by `KidJwtDecoder` ([20.10](#oauth2-rfc8705)) | `401` |
| 6 | Scope `greetings.read` | `SecurityConfig`: `hasAuthority("SCOPE_greetings.read")` | `403` |

</details>

The response names both identities: `callerCn` from the certificate, `callerClientId` from the
token's `azp`. RFC 8705 ties them together: the token carries the thumbprint of the certificate it
was issued to, and the producer accepts it only on a connection made with that certificate. Insomnia's
own `greetingsToken`, fetched with a secret, isn't bound to any certificate, so the producer answers
`401` ([20.10](#oauth2-rfc8705)).

<a id="oauth2-keycloak"></a>
### <span style="color:hsl(80,80%,50%)">20.2 Keycloak in docker compose</span>

<img src="images/tables/README/keycloak-in-docker-compose.webp" width="743" alt="Table: Keycloak in docker compose (Image, Command, Port, Port, KC_HOSTNAME, KC_HTTPS_KEY_STORE_FILE, KC_HTTPS_TRUST_STORE_FILE, KC_HTTPS_CLIENT_AUTH, KC_HTTP_MANAGEMENT_SCHEME, Admin, Health check, KC_LOG_LEVEL)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Keycloak in docker compose -->
| Setting | Value | Why |
|---|---|---|
| Image | `quay.io/keycloak/keycloak:26.8.2` | Latest release |
| Command | `start-dev --import-realm` | Dev mode: plain HTTP, plus HTTPS because a keystore is set; H2 store inside the container. Imports [`keycloak/realm-mtls-demo.json`](keycloak/realm-mtls-demo.json) on first start |
| Port | host `8180` → container `8080` | `8080` is often taken |
| Port | host `8543` → container `8443` | HTTPS that asks for a client certificate (RFC 8705, [20.10](#oauth2-rfc8705)). On the host, `8443` is service-producer |
| `KC_HOSTNAME` | `http://localhost:8180` | Fixed issuer `http://localhost:8180/realms/mtls-demo`, however Keycloak is reached (also via `:8543`). The services compare `iss` with it |
| `KC_HTTPS_KEY_STORE_FILE`, `KC_HTTPS_TRUST_STORE_FILE` | `keycloak/tls/keycloak-keystore.p12`, `keycloak/tls/truststore.p12`, mounted read-only | Server certificate from the demo CA (SAN `localhost`, `keycloak`); the truststore holds the demo CA and checks client certificates. [`keycloak/generate-certs.sh`](keycloak/generate-certs.sh) re-issues both |
| `KC_HTTPS_CLIENT_AUTH` | `request` | Asks every HTTPS caller for a certificate without requiring one; each client's settings decide what happens without it |
| `KC_HTTP_MANAGEMENT_SCHEME` | `http` | Otherwise the management port inherits HTTPS and the plain-HTTP health check fails |
| Admin | `admin` / `admin` (`KEYCLOAK_ADMIN`, `KEYCLOAK_ADMIN_PASSWORD`) | Admin console: http://localhost:8180/admin |
| Health check | `GET /health/ready` on management port `9000`, via bash `/dev/tcp` | The image has no `curl`. `docker compose up --wait` waits for it |
| `KC_LOG_LEVEL` | `info` | `KC_LOG_LEVEL=info,org.keycloak.services:debug docker compose up -d keycloak` logs why a token was refused |

</details>

There is no volume: `docker compose down` throws Keycloak's data away and the next `up` imports
the realm again. After editing the realm file, run `docker compose up -d --force-recreate keycloak`.

<a id="oauth2-realm"></a>
### <span style="color:hsl(300,70%,60%)">20.3 The `mtls-demo` realm</span>

**Client scopes.** A scope here does two things: it puts its name into the token's `scope` claim,
and its audience mapper puts the API's name into `aud`. So a token can only reach an API whose
scope the client was allowed to request.

<img src="images/tables/README/the-mtls-demo-realm.webp" width="700" alt="Table: The mtls-demo realm (greetings.read, hello.read, basic, profile, email, roles, service_account, kc-admin-api)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The mtls-demo realm -->
| Scope | Adds to the access token | Grants |
|---|---|---|
| `greetings.read` | `scope: greetings.read`, `aud: service-producer` | `GET /api/v1/greetings/**` on the producer |
| `hello.read` | `scope: hello.read`, `aud: service-consumer` | `GET /api/v1/hello/**` on the consumer |
| `basic`, `profile`, `email`, `roles`, `service_account` | `sub`, user claims, roles, `client_id` | Keycloak built-ins, spelled out in the file ([20.9](#oauth2-gotchas)) |
| `kc-admin-api` | `aud: http://localhost:8180/admin/realms/mtls-demo` | Required by the Admin REST API since Keycloak 26.8 |

</details>

**Clients.** A *default* scope is always in the token. An *optional* scope is added only when the
token request asks for it with `scope=`.

<img src="images/tables/README/client-type-secret-grants-default-api-scope-option.webp" width="1000" alt="Table: Client, Type, Secret, Grants, Default API scope, Optional, Used by (service-consumer, insomnia-client, untrusted-client, service-producer, mtls-admin, insomnia-public)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Client | Type | Secret | Grants | Default API scope | Optional | Used by |
|---|---|---|---|---|---|---|
| `service-consumer` | confidential, `client-x509` | none: client certificate with subject `O=com.org,CN=service-consumer` (`tls_client_auth`) | client credentials | — | `greetings.read` | the consumer application, to call the producer; tokens bound to the certificate ([20.10](#oauth2-rfc8705)) |
| `insomnia-client` | confidential | `insomnia-client-secret` | client credentials | `hello.read` | `greetings.read` | Insomnia and `curl` |
| `untrusted-client` | confidential | `untrusted-client-secret` | client credentials | — | — | negative tests: its tokens have no API `aud` |
| `service-producer` | confidential, no grant | `service-producer-secret` | — | — | — | token introspection as the producer |
| `mtls-admin` | confidential; service account with `realm-management/realm-admin` | `mtls-admin-secret` | client credentials | `kc-admin-api` | — | Admin REST API without a user password |
| `insomnia-public` | public | — | authorization code (+ PKCE), device, password | `hello.read` | `greetings.read` | user flows; user `demo` / `demo` |

</details>

`service-consumer` has `greetings.read` only as optional scope, so the application asks for it
explicitly (`scope: greetings.read` in its `application.yml`). Least privilege: a token holds only
the scopes a call needs. Login and admin events are on, kept for one hour (Admin API → *Login events*).

The secrets are committed demo values, like the `.p12` stores. They are not secret.

<a id="oauth2-curl"></a>
### <span style="color:hsl(45,80%,50%)">20.4 Get a token and call the APIs</span>

```bash
KC=http://localhost:8180/realms/mtls-demo/protocol/openid-connect

# client credentials: insomnia-client gets its default scope hello.read
TOKEN=$(curl -s -d grant_type=client_credentials -d client_id=insomnia-client \
  -d client_secret=insomnia-client-secret $KC/token | jq -r .access_token)

# look inside (decoding only — this verifies nothing)
cut -d. -f1 <<<"$TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null; echo
# {"alg":"RS256","typ" : "JWT","kid" : "_6XW7WPUbOCX2rW9XtW567zxSS1v8KoRAR2R7hDk3aM"}
cut -d. -f2 <<<"$TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null | jq -c '{iss, aud, azp, scope, exp}'
# {"iss":"http://localhost:8180/realms/mtls-demo","aud":"service-consumer","azp":"insomnia-client","scope":"hello.read","exp":1796493941}

curl --cacert certs/out/ca.crt -H "Authorization: Bearer $TOKEN" \
  "https://localhost:9443/api/v1/hello/himansu?lang=fr"
# {"consumer":"service-consumer","callerClientId":"insomnia-client","upstream":{"message":"Bonjour, himansu !",
#  "language":"fr","servedBy":"service-producer","callerCn":"service-consumer","callerClientId":"service-consumer",…}}

# straight to the producer: client certificate + a token bound to it (RFC 8705, 20.10).
# service-consumer logs in on :8543 with the same certificate: client_id, no secret
TOKEN=$(curl -s --cacert certs/out/ca.crt --cert certs/out/service-consumer.crt --key certs/out/service-consumer.key \
  -d grant_type=client_credentials -d client_id=service-consumer -d scope=greetings.read \
  https://localhost:8543/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
curl --cacert certs/out/ca.crt --cert certs/out/service-consumer.crt --key certs/out/service-consumer.key \
  -H "Authorization: Bearer $TOKEN" "https://localhost:8443/api/v1/greetings/himansu?lang=de"
# {"message":"Hallo, himansu!","language":"de","servedBy":"service-producer","callerCn":"service-consumer",
#  "callerClientId":"service-consumer",…}

# insomnia-client's token has the right aud and scope but isn't bound (it logs in with a secret;
# client_secret_basic this time: id and secret in the Authorization header)
TOKEN=$(curl -s -u insomnia-client:insomnia-client-secret -d grant_type=client_credentials \
  -d scope=greetings.read $KC/token | jq -r .access_token)
curl -s -o /dev/null -w '%{http_code}\n' --cacert certs/out/ca.crt --cert certs/out/service-consumer.crt \
  --key certs/out/service-consumer.key -H "Authorization: Bearer $TOKEN" https://localhost:8443/api/v1/greetings/himansu
# 401
```

<a id="oauth2-client"></a>
### <span style="color:hsl(165,80%,45%)">20.5 service-consumer as OAuth client — tokens for Feign</span>

```yaml
spring.security.oauth2.client:
  registration:
    service-producer:                      # registration id = clients.producer.oauth2-registration-id
      provider: keycloak
      client-id: ${OAUTH_CLIENT_ID:service-consumer}
      client-authentication-method: tls_client_auth   # no client-secret: the certificate logs in (RFC 8705)
      authorization-grant-type: client_credentials
      scope: greetings.read
  provider:
    keycloak:
      token-uri: ${oauth.mtls-token-uri}   # OAUTH_MTLS_TOKEN_URI, default https://localhost:8543/realms/mtls-demo/protocol/openid-connect/token
```

<img src="images/tables/README/service-consumer-as-oauth-client-tokens-for-feign.webp" width="1000" alt="Table: Service-consumer as OAuth client — tokens for Feign (Token source, Token request, Header, Errors)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Service-consumer as OAuth client — tokens for Feign -->
| Piece | Class | Does |
|---|---|---|
| Token source | `ProducerClientConfig#producerAuthorizedClientManager` | [`AuthorizedClientServiceOAuth2AuthorizedClientManager`][AuthorizedClientServiceOAuth2AuthorizedClientManager] with the client-credentials provider. Works outside any HTTP request. Keeps the token in the `OAuth2AuthorizedClientService` and fetches a new one when less than 60 s remain |
| Token request | `ProducerClientConfig#mtlsTokenEndpoint` | [`RestClientClientCredentialsTokenResponseClient`][RestClientClientCredentialsTokenResponseClient] on a `RestClient` over the **same SSL bundle as Feign**, so the certificate Keycloak binds the token to is the one the producer sees. `setParametersConverter(new DefaultOAuth2TokenRequestParametersConverter<>())` keeps the default form (`client_id`, no `Authorization` header) and lifts the guard that otherwise refuses `tls_client_auth` ([20.9](#oauth2-gotchas)) |
| Header | `ProducerFeignConfiguration#producerBearerTokenInterceptor` | Feign [`RequestInterceptor`][RequestInterceptor]: adds `Authorization: Bearer <token>` to every producer call, next to the client certificate the SSL bundle already supplies |
| Errors | `UpstreamExceptionHandler` | Keycloak down or the certificate refused → [`OAuth2AuthorizationException`][OAuth2AuthorizationException] → `502` `Could not obtain an access token for service-producer` |

</details>

The provider has a `token-uri` and no `issuer-uri`. An `issuer-uri` would make Boot read Keycloak's
discovery document at startup, so the consumer could not start while Keycloak is down.

<a id="oauth2-kid"></a>
### <span style="color:hsl(260,60%,65%)">20.6 Token validation by `kid` — Auth0 java-jwt + jwks-rsa</span>

Spring Boot's default resource-server decoder is Nimbus. Here both services replace it with
`KidJwtDecoder` from the [`oauth-jwt`](oauth-jwt/README.md) module. It is built on two Auth0
libraries: [`java-jwt`][java-jwt] 4.6.2 checks the signature and claims, and [`jwks-rsa`][jwks-rsa]
0.24.2 turns a `kid` into a public key. Both use Jackson internally (Jackson 2, version managed by
Boot's `jackson-2-bom`), and the decoder turns the verified header and payload into Spring's `Jwt`
with Boot's Jackson 3.

```java
@Bean
JwtDecoder jwtDecoder(
        @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
        @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") List<String> audiences) {
    KidJwtDecoder decoder = KidJwtDecoder.forIssuer(issuer, audiences);
    decoder.setJwtValidator(CertificateBoundTokenValidator.forCurrentRequest(true));  // RFC 8705, 20.10; consumer: false
    return decoder;
}
```

A JWT header names the key that signed it. Keycloak's JWKS lists its public keys by `kid`:

```bash
curl -s $KC/certs | jq -c '.keys[] | {kid, use, alg}'
# {"kid":"_6XW7WPUbOCX2rW9XtW567zxSS1v8KoRAR2R7hDk3aM","use":"sig","alg":"RS256"}    ← the token's kid
# {"kid":"9QeQJT0TNWF_Lxl_1GMjKMO9REmfvJ-OkMH0m3RkH2o","use":"enc","alg":"RSA-OAEP"} ← encryption only
```

<img src="images/diagrams/readme-27-token-validation-by-kid-auth0-java-jwt-jwks-rsa.jpg" width="1000" alt="Token validation by kid — Auth0 java-jwt + jwks-rsa">

<img src="images/tables/README/token-validation-by-kid-auth0-java-jwt-jwks-rsa.webp" width="860" alt="Table: Token validation by kid — Auth0 java-jwt + jwks-rsa (Key rotation, Key removed, Made-up kids, Algorithm confusion, Encryption key, Keycloak down, Startup)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Token validation by kid — Auth0 java-jwt + jwks-rsa -->
| Concern | How it is handled |
|---|---|
| Key rotation | Keycloak adds a key with a new `kid`. The first token signed with it misses the cache, and jwks-rsa downloads the JWKS again |
| Key removed | Every 10 hours the decoder drops all keys and reads discovery and the JWKS again. A key Keycloak has removed, for example a leaked one, is refused from then on, or at once after a restart |
| Made-up `kid`s | Each cache miss costs a download, so jwks-rsa's token bucket allows 10 at once and refills by one every 6 seconds. With the bucket empty, every `kid` not in the cache fails fast without contacting Keycloak, a real new key included, until the next refill |
| Algorithm confusion | The algorithm is picked from the **key**, not just the header. `alg: none` and an HS256 token "signed" with the RSA public key are refused before any verification |
| Encryption key | Keycloak's `use: enc` key (RSA-OAEP) is never accepted for signatures |
| Keycloak down | Downloading discovery or the JWKS fails with a plain `JwtException`, not `BadJwtException`. Spring answers `500`: a server problem, not a bad token. Keys already cached keep working until the 10 hours are up; after that, valid tokens get `500` too until Keycloak is back. A Keycloak that accepts the connection but never answers counts as down after 5 seconds |
| Startup | Nothing is downloaded until the first token arrives, so both services start without Keycloak |

</details>

`oauth-jwt` has its own unit tests (`KidJwtDecoderTest`, no Docker) against `FakeIssuer`:
a JDK `HttpServer` serving a discovery document and a JWKS, which signs Keycloak-shaped tokens.
`FakeIssuer` ships as a test-jar, and the producer's `MtlsIntegrationTest` uses it too, so the real
decoder looks up each `kid` over HTTP there as well.

#### Q&A — Can a forged token use a real `kid`?

**Q: The signature is checked with the JWKS key its `kid` names. Can't a forged token simply carry
the same `kid`?**

**A:** It can, and it's still rejected. The `kid` is public — in every real token's header and in the
JWKS at `/certs` — so copying it is trivial. But the `kid` only says **which public key to check
with**:

1. `kid: abc123` → the decoder finds Keycloak's real RSA **public** key in the JWKS.
2. It checks the signature with that key.
3. The attacker signed with **their own** private key; only a signature made with Keycloak's private
   key verifies → `The Token's Signature resulted invalid` → `401`.

Tampering is the same: change `scope` or `aud` in a real token's payload and the `kid` is still
right, but the signature no longer matches the changed bytes → `401`.

<img src="images/tables/README/q-a-can-a-forged-token-use-a-real-kid.webp" width="700" alt="Table: Q&amp;A — Can a forged token use a real kid? (Real kid, own private key, alg: HS256, HMAC keyed with the RSA public key, alg: none, no signature, jku / x5u / jwk header pointing to the attacker's key, kid of …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Can a forged token use a real kid? -->
| Attack | Idea | Why it fails in `KidJwtDecoder` |
|---|---|---|
| Real `kid`, own private key | hope the lookup is the only check | signature check with Keycloak's public key fails |
| `alg: HS256`, HMAC keyed with the RSA **public** key | algorithm confusion: the public key is downloadable | the algorithm follows the **key type**: RSA → RS256/384/512 only |
| `alg: none`, no signature | skip the signature | not accepted |
| `jku` / `x5u` / `jwk` header pointing to the attacker's key | "verify me with this key instead" | ignored: keys only come from the configured issuer's JWKS |
| `kid` of Keycloak's encryption key (`use: enc`) | use a real key meant for something else | rejected, not a signing key |
| Thousands of made-up `kid`s | make the service hammer Keycloak | unknown `kid` → `401`; downloads capped at about 10 a minute |

</details>

`KidJwtDecoderTest.publishedKidWithWrongPrivateKeyFailsSignatureCheck` is exactly this case.

#### Q&A — How does the producer validate a token without the private key?

**Q: How does the producer validate the JWT offline without the private key? Is the public key enough?**

**A:** Yes, the public key is enough — that's the point of RS256. Keycloak signs with its private
key; anyone with the public key can check the signature but can't make one.

A JWT is `header.payload.signature`, each part base64url-encoded:

<img src="images/tables/README/a-jwt-is-header-payload-signature-each-part-base64.webp" width="700" alt="Table: A JWT is header.payload.signature, each part base64url-encoded (Key, Input, Step 1, Step 2, Result)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: A JWT is header.payload.signature, each part base64url-encoded -->
| | Keycloak (signs) | Producer (verifies) |
|---|---|---|
| Key | **private** key, never leaves Keycloak | **public** key `n`, `e` from the JWKS |
| Input | the bytes `header.payload` | the same bytes from the token |
| Step 1 | SHA-256 hash | SHA-256 hash |
| Step 2 | padded hash ^ private exponent `d` mod `n` → signature | signature ^ `e` mod `n` → the padded hash Keycloak signed |
| Result | `signature` part of the token | compare the two hashes: equal → valid |

</details>

Making a signature that comes out right under `^e mod n` needs `d`; getting `d` from `n` and `e`
means factoring a 2048-bit number. Checking needs only `n` and `e`, which are public. So the
producer can verify tokens but can't create them.

Try it with openssl and nothing but the public key (Keycloak running, `jq` installed):

```bash
TOKEN=$(curl -s -u insomnia-client:insomnia-client-secret -d grant_type=client_credentials \
  http://localhost:8180/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
b64d() { local s=$(echo -n "$1" | tr '_-' '/+'); while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done; echo -n "$s" | base64 -d; }
H=${TOKEN%%.*}; R=${TOKEN#*.}; P=${R%%.*}; S=${R#*.}
KID=$(b64d $H | jq -r .kid)
X5C=$(curl -s http://localhost:8180/realms/mtls-demo/protocol/openid-connect/certs \
  | jq -r --arg k "$KID" '.keys[]|select(.kid==$k)|.x5c[0]')
{ echo "-----BEGIN CERTIFICATE-----"; echo "$X5C" | fold -w64; echo "-----END CERTIFICATE-----"; } \
  | openssl x509 -pubkey -noout > public.pem
echo -n "$H.$P" > signed-part.txt; b64d $S > sig.bin
openssl dgst -sha256 -verify public.pem -signature sig.bin signed-part.txt   # Verified OK
```

Result against the running Keycloak: the real token gives `Verified OK`; with `scope` changed in
the payload, `bad signature`; re-signed with another RSA key under the same `kid`,
`padding check failed`.

"Offline" means that Keycloak is not asked about each token: the producer downloads the public keys on the
first token, keeps them for up to 10 hours, and goes back earlier only for a `kid` it doesn't know.

**Introspection** is the online alternative: POST every token to `/token/introspect` and get
`{"active": true}`. One network call per request and Keycloak must be up, but it notices a token
revoked before expiry. Offline validation doesn't, which is why access tokens here live only 300 s.

#### Q&A — Who provides the `kid` the validator matches?

**Q: So to validate with the public key, the `kid` must match on the consumer side, and Keycloak gives
that `kid`?**

**A:** Mostly. Keycloak provides **both** ends of the match:

<img src="images/tables/README/a-mostly-keycloak-provides-both-ends-of-the-match.webp" width="860" alt="Table: Keycloak provides both ends of the match (Token header kid, JWKS entry kid)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Keycloak provides both ends of the match -->
| Where | Put there by | Example |
|---|---|---|
| Token header `kid` | Keycloak, when it signs with its active private key | `{"alg":"RS256","kid":"_6XW7WPUbOCX…"}` |
| JWKS entry `kid` | Keycloak, publishing its public keys at `/protocol/openid-connect/certs` | `{"kid":"_6XW7WPUbOCX…","kty":"RSA","alg":"RS256","use":"sig","n":…,"e":…}` |

</details>

The validator only matches them; it never chooses a `kid` itself. And the validator is whichever
service **receives** the token:

<img src="images/tables/README/q-a-who-provides-the-kid-the-validator-matches.webp" width="700" alt="Table: Q&amp;A — Who provides the kid the validator matches? (hello.read, greetings.read)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Q&A — Who provides the kid the validator matches? -->
| Token | Fetched by | Sent to | Validated by |
|---|---|---|---|
| `hello.read` | Insomnia / curl (`insomnia-client`) | service-consumer | **service-consumer** (`aud` = service-consumer) |
| `greetings.read` | **service-consumer** (client credentials) | service-producer | **service-producer** (`aud` = service-producer) |

</details>

The consumer validates inbound tokens but just forwards its own outbound token; the producer
validates that one.

The `kid` is a lookup hint, not a security check: the signature decides. It exists because the JWKS
holds several keys. Keycloak publishes one for signatures (`RS256`, `use: sig`) and one for encryption
(`RSA-OAEP`, `use: enc`), and during rotation the old and new signing keys side by side.

<a id="oauth2-status-codes"></a>
### <span style="color:hsl(30,80%,55%)">20.7 Status codes — 401 vs 403</span>

`401` means "no valid token": the `WWW-Authenticate` header says why. `403` means "valid token,
but not allowed" (or, on the producer, an unknown certificate CN).

<img src="images/tables/README/status-codes-401-vs-403.webp" width="735" alt="Table: Status codes — 401 vs 403 (No Authorization header, untrusted-client token (no aud of ours), helloToken sent to the producer, Token whose kid is not in the JWKS, Expired token, Token without cnf (not …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Status codes — 401 vs 403 -->
| Request | Status | `WWW-Authenticate` / body |
|---|---|---|
| No `Authorization` header | `401` | `Bearer` |
| `untrusted-client` token (no `aud` of ours) | `401` | `error="invalid_token", error_description="The aud claim is not valid"` |
| `helloToken` sent to the producer | `401` | same: its `aud` is `service-consumer` |
| Token whose `kid` is not in the JWKS | `401` | `error_description="No signing key with kid 'xx' in the JWKS of http://localhost:8180/realms/mtls-demo"` |
| Expired token | `401` | `error_description="Jwt expired at …"` |
| Token without `cnf` (not certificate-bound) sent to the producer | `401` | `error_description="Access token is not certificate-bound (no cnf claim); this resource accepts only RFC 8705 tokens"` |
| Token bound to another certificate (producer) | `401` | `error_description="x5t#S256 of the client certificate does not match the cnf claim of the access token"` |
| Certificate-bound token sent to the consumer (`:9443` asks for no certificate) | `401` | `error_description="Access token is certificate-bound, but the request has no client certificate"`. No client of the realm gets one with `aud: service-consumer`; `CertificateBoundTokenValidatorTest` covers it |
| `service-consumer` token request without its certificate (`:8180`, or `:8543` without one) | `401` from Keycloak | `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}` |
| Valid token without the scope | `403` | `error="insufficient_scope"` |
| Valid token, certificate CN `service-unknown` (producer) | `403` | Boot's error JSON, from `ClientCertificateFilter` |
| Keycloak unreachable and the key not cached yet | `500` | server error |

</details>

With Keycloak's settings, a token cannot carry `aud: service-producer` without `greetings.read`,
because the same scope adds both. So the `403 insufficient_scope` case only shows up in the tests
(`tokenWithoutGreetingsScopeIsForbidden`, `tokenWithoutHelloScopeIsForbidden`).

Every `401` also names the protected resource metadata (RFC 9728), which Spring Security serves on
both services, e.g. `resource_metadata="https://localhost:8443/.well-known/oauth-protected-resource"`.
The producer's document names the Keycloak realm as authorization server and says
`tls_client_certificate_bound_access_tokens: true`. Spring Security sets `error_uri` to RFC 6750
§3.1 for every `invalid_token`, also for the RFC 8705 checks.

<a id="oauth2-insomnia"></a>
### <span style="color:hsl(200,80%,55%)">20.8 Keycloak endpoints in Insomnia</span>

The collection carries five Keycloak folders, 52 requests in all:

<img src="images/tables/README/the-collection-carries-five-keycloak-folders-52-re.webp" width="700" alt="Table: The collection carries five Keycloak folders, 52 requests in all (1. Discovery and keys, 2. Token endpoint: client credentials, 3. Token endpoint: user flows, 4. Introspection, userinfo, revocation, logout, 5. …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The collection carries five Keycloak folders, 52 requests in all -->
| Folder | Requests |
|---|---|
| 1. Discovery and keys | OpenID configuration, RFC 8414 metadata, UMA 2.0 configuration, JWKS, realm public info |
| 2. Token endpoint: client credentials | `insomnia-client` (default scope · `+greetings.read`), `service-consumer` with mTLS client authentication on `:8543` (and the same form on `:8180`: `401`), `untrusted-client`, invalid scope (`400`), wrong secret (`401`), `mtls-admin` |
| 3. Token endpoint: user flows | authorization code + PKCE (Insomnia's OAuth 2.0 tab, browser login), password grant, refresh token, device authorization + polling, pushed authorization request (PAR) |
| 4. Introspection, userinfo, revocation, logout | introspect as `service-consumer` (mTLS, `:8543`) / `service-producer` / a client outside `aud` (`active: false`), userinfo, revoke, logout |
| 5. Admin REST API | admin token, server info, realms, realm, keys, clients, client by `clientId`, client secret, service-account user, client scopes, session stats, users (list, count, create, find, reset password, sessions, delete), realm roles (list, create, delete), login events, admin events, log out all |

</details>

**Token chaining.** The service folders don't paste tokens. Environment variables hold Insomnia
*response* tags: `helloToken` reads `$.access_token` from the last response of
*POST — insomnia-client, default scope*, and sends that request again when its last response is
older than 240 s (tokens live 300 s). The same goes for `greetingsToken`, `consumerToken`,
`untrustedToken`, `realmAdminToken`, `adminToken` (60 s token, re-fetched after 50 s), `userToken`,
and for ids such as `insomniaClientUuid` and `newUserId`. One request also shows Insomnia's own
**Auth → OAuth 2.0** tab with the client credentials grant. `consumerToken` comes from `:8543`,
fetched with the client certificate configured for that host, so it is bound to that certificate
([19.3](#insomnia-client-certificates)).

<a id="oauth2-gotchas"></a>
### <span style="color:hsl(0,70%,60%)">20.9 Gotchas found while building this</span>

<img src="images/tables/README/gotchas-found-while-building-this.webp" width="781" alt="Table: Gotchas found while building this (Access tokens without sub; the Admin API refuses tokens, Admin API 401 even with realm-admin; debug log Expected audience not available in the token, Introspection returns …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Gotchas found while building this -->
| Symptom | Cause | Fix in this repo |
|---|---|---|
| Access tokens without `sub`; the Admin API refuses tokens | A realm import that lists `clientScopes` replaces **all** built-in scopes | The file defines `basic` (`sub`), `profile`, `email`, `roles` (with *audience resolve*), `service_account`, `kc-admin-api` |
| Admin API `401` even with `realm-admin`; debug log `Expected audience not available in the token` | Keycloak 26.8 wants `aud` = the realm's admin URL | `kc-admin-api` scope (`oidc-admin-api-audience-mapper`) on `mtls-admin` |
| Introspection returns `{"active": false}` for a valid token | Keycloak 26 lets only a client in the token's `aud` (or its `azp`) introspect it | Introspect as the resource server: `service-consumer` or `service-producer` |
| Device grant: `Missing parameter: code_challenge_method` | PKCE forced on the client (`pkce.code.challenge.method: S256`) applies to the device grant too | PKCE not forced on `insomnia-public`; Insomnia still sends it for the code flow |
| Import fails: `Value too long for column "DESCRIPTION"` | Client descriptions are limited to 255 characters | Short descriptions |
| Warning `'Full scope allowed' switch … deprecated` | `fullScopeAllowed: true` | `fullScopeAllowed: false` everywhere; `clientScopeMappings` gives `mtls-admin` its role |
| `NoClassDefFoundError: com/fasterxml/jackson/databind/cfg/DatatypeFeature` in actuator | A third-party BOM imported in our `dependencyManagement` pinned an old Jackson 2 databind over Boot's `jackson-2-bom` (seen with `jjwt-bom`) | No such BOM; Auth0's Jackson 2 dependency resolves to Boot's 2.21.x |
| `403` for an unknown CN turned into `401` | Spring Security ran before the CN filter | `ClientCertificateFilter` is `@Order(SecurityFilterProperties.DEFAULT_FILTER_ORDER - 10)` |
| Keycloak `unhealthy` after adding HTTPS | With a keystore set, the management port 9000 inherits HTTPS; the health check speaks plain HTTP | `KC_HTTP_MANAGEMENT_SCHEME: http` |
| `tls_client_auth` answers `401 invalid_client` with the right certificate | `x509.subjectdn` is compared with the subject in RFC 2253 order: `O=com.org,CN=service-consumer`, not `CN=service-consumer, O=com.org` | The RFC 2253 form, as `openssl x509 -noout -subject -nameopt RFC2253` prints it |
| Warning `Option 'x509.casubjectdn' is null or empty, this configuration is deprecated` | Without an issuer DN, any CA in Keycloak's truststore may issue the matching subject | `x509.casubjectdn: O=com.org,CN=mTLS Demo Root CA` |
| `IllegalArgumentException`: *This class supports client_secret_basic, client_secret_post, and none by default* | Spring Security's token clients refuse other authentication methods while their request converters are the defaults | `setParametersConverter(new DefaultOAuth2TokenRequestParametersConverter<>())`: same form, guard lifted |
| `invalid_request`: *Client Certification missing for MTLS HoK Token Binding* | A client with certificate-bound tokens switched on asked for a token without a certificate (plain HTTP, or no certificate on `:8543`) | Fetch its tokens on `:8543` with the certificate |
| Producer `401` `x5t#S256 … does not match` from Insomnia | `localhost:8543` and `localhost:8443` use different `CN=service-consumer` keystores | The same `.p12` for both hosts ([19.3](#insomnia-client-certificates)) |
| Mermaid cuts a sequence-diagram label at `x5t` | `#` starts a comment in a sequence diagram | Write `#35;`: `x5t#35;S256` |

</details>

<a id="oauth2-rfc8705"></a>
### <span style="color:hsl(140,60%,45%)">20.10 RFC 8705 — mTLS client authentication and certificate-bound tokens</span>

A bearer token works for whoever holds it. Copied from a log line, a proxy or a heap dump, it is as
good as the original until it expires. [RFC 8705][rfc8705] (*OAuth 2.0 Mutual-TLS Client
Authentication and Certificate-Bound Access Tokens*) closes that gap with the certificate the client
already has. `service-consumer` uses both of its parts:

<img src="images/tables/README/rfc-8705-mtls-client-authentication-and-certificat.webp" width="700" alt="Table: RFC 8705 — mTLS client authentication and certificate-bound tokens (§2 mutual-TLS client authentication, §3 certificate-bound access tokens)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: RFC 8705 — mTLS client authentication and certificate-bound tokens -->
| RFC 8705 | What it means | Here |
|---|---|---|
| §2 mutual-TLS client authentication | The client proves who it is to the token endpoint with its certificate in the TLS handshake, instead of a secret. `tls_client_auth` (§2.1): a CA-issued certificate whose subject is registered for the client. `self_signed_tls_client_auth` (§2.2): a registered self-signed certificate | `tls_client_auth` on Keycloak's HTTPS port `8543`. The Keycloak client is `client-x509` with subject `O=com.org,CN=service-consumer`, issued by the demo CA. `service-consumer` has no secret |
| §3 certificate-bound access tokens | The authorization server writes the SHA-256 thumbprint of that certificate into the token, `"cnf": {"x5t#S256": "…"}`. A resource server accepts the token only on a mutual-TLS connection made with the same certificate | Keycloak binds every `service-consumer` token (`tls.client.certificate.bound.access.tokens`). The producer accepts **only** bound tokens and compares the thumbprint with its handshake certificate |

</details>

![RFC 8705 in learning-mtls: service-consumer logs in to Keycloak's mTLS token endpoint with its certificate, gets a token bound to it, and calls service-producer with the same certificate; a copied token sent with another certificate gets 401](docs/images/rfc8705-sequence.png)

*Source: [`docs/diagrams/rfc8705-sequence.mmd`](docs/diagrams/rfc8705-sequence.mmd). After editing it,
run [`docs/diagrams/render.sh`](docs/diagrams/render.sh): mermaid-cli through `npx`, with the local Chrome.*

<img src="images/tables/README/step-what-happens.webp" width="860" alt="Table: Step, What happens (1, 2, 3, 4, 5–6, 7, 8–10)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Step | What happens |
|---|---|
| 1 | The consumer opens TLS to `:8543`. Keycloak asks for a certificate (`KC_HTTPS_CLIENT_AUTH=request`), and the consumer sends its certificate plus `CertificateVerify`, a signature made with its private key. That signature is the proof of possession: a copied certificate can't produce it. Keycloak checks the chain against `keycloak/tls/truststore.p12` |
| 2 | The token request carries `client_id` but no secret and no `Authorization` header: what Spring Security sends for `client-authentication-method: tls_client_auth`. Keycloak compares the certificate's subject and issuer with `x509.subjectdn` and `x509.casubjectdn` (else `401 invalid_client`) and computes `x5t#S256` = base64url(SHA-256(DER certificate)) |
| 3 | The token holds `cnf.x5t#S256`. The consumer caches it until shortly before it expires |
| 4 | The consumer calls the producer over the **same SSL bundle**, so the producer sees the certificate the token is bound to: `ProducerClientConfig` builds the token client from `clients.producer.ssl-bundle`, the bundle Feign uses. Tomcat checks the chain, `ClientCertificateFilter` the CN |
| 5–6 | The request carries the token. `KidJwtDecoder` verifies it with the JWKS key its `kid` names, then `CertificateBoundTokenValidator` hashes the handshake certificate and compares; the scope comes last |
| 7 | `200`, `callerCn` and `callerClientId` both `service-consumer` |
| 8–10 | Someone with a copy of the token and another trusted certificate, even one with `CN=service-consumer`, passes TLS and the CN check, and gets `401`: the thumbprints differ |

</details>

**Where each part lives**

<img src="images/tables/README/where-what-it-does.webp" width="860" alt="Table: Where, What it does (docker-compose.yml, keycloak/generate-certs.sh, keycloak/realm-mtls-demo.json, service-consumer: application.yml, service-consumer: ProducerClientConfig, service-consumer: SecurityConfig, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Where | What it does |
|---|---|
| [`docker-compose.yml`](docker-compose.yml) | Keycloak's HTTPS listener: host `8543` → HTTPS `8443`, `KC_HTTPS_CLIENT_AUTH=request`, keystore and truststore from `keycloak/tls`, management port on HTTP ([20.2](#oauth2-keycloak)) |
| [`keycloak/generate-certs.sh`](keycloak/generate-certs.sh) | Issues Keycloak's server certificate from the demo CA (SAN `localhost`, `keycloak`) and writes the truststore that checks client certificates ([section 4](#certificates)) |
| [`keycloak/realm-mtls-demo.json`](keycloak/realm-mtls-demo.json) | `service-consumer`: `client-x509` authenticator, subject and issuer DN, certificate-bound tokens on, no secret |
| `service-consumer`: [`application.yml`](service-consumer/src/main/resources/application.yml) | `client-authentication-method: tls_client_auth`, no `client-secret`, `token-uri: ${oauth.mtls-token-uri}` (`OAUTH_MTLS_TOKEN_URI`) |
| `service-consumer`: `ProducerClientConfig` | Token client on a `RestClient` built from the Feign client's SSL bundle ([20.5](#oauth2-client)) |
| `service-consumer`: `SecurityConfig` | Inbound: a bound token must match the caller's certificate. `:9443` asks for none, so bound tokens are refused there and plain ones pass |
| [`oauth-jwt`](oauth-jwt/README.md) | `CertificateBoundTokenValidator`, plus `KidJwtDecoder#setJwtValidator` to run it after signature, `iss`, `exp` and `aud` |
| `service-producer`: `SecurityConfig`, `MtlsProperties` | The validator in required mode (`mtls.require-certificate-bound-tokens: true`); RFC 9728 metadata with `tls_client_certificate_bound_access_tokens: true` |
| [`insomnia-collection.json`](insomnia-collection.json) | `consumerToken` from `:8543` with `tls_client_auth`, used by the producer folder; negative requests for an unbound token and a login without a certificate ([19.3](#insomnia-client-certificates)) |

</details>

The Keycloak client, from the realm file:

```json
{
  "clientId": "service-consumer",
  "clientAuthenticatorType": "client-x509",
  "attributes": {
    "x509.subjectdn": "O=com.org,CN=service-consumer",
    "x509.casubjectdn": "O=com.org,CN=mTLS Demo Root CA",
    "x509.allow.regex.pattern.comparison": "false",
    "tls.client.certificate.bound.access.tokens": "true"
  }
}
```

**Try it.** Keycloak running, the producer started; the committed stores are enough, curl reads
PKCS#12 directly:

```bash
CA=insomnia-certs/ca.crt                                                   # the demo CA (public)
APP=service-consumer/src/main/resources/ssl/service-consumer-keystore.p12  # the consumer application's identity
KC_MTLS=https://localhost:8543/realms/mtls-demo/protocol/openid-connect

# tls_client_auth: certificate in the handshake, client_id in the form, no secret
TOKEN=$(curl -s --cacert $CA --cert-type P12 --cert $APP:changeit \
  -d grant_type=client_credentials -d client_id=service-consumer -d scope=greetings.read \
  $KC_MTLS/token | jq -r .access_token)
cut -d. -f2 <<<"$TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null | jq -c '{azp, aud, scope, cnf}'
# {"azp":"service-consumer","aud":"service-producer","scope":"greetings.read","cnf":{"x5t#S256":"0Hqcin9jtCbNsfqZ2ldnW5-JiCKVAqWGTDGztyrybyk"}}

# the same thumbprint, computed from the certificate: base64url(SHA-256(DER))
openssl pkcs12 -in $APP -passin pass:changeit -clcerts -nokeys | openssl x509 -outform DER \
  | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
# 0Hqcin9jtCbNsfqZ2ldnW5-JiCKVAqWGTDGztyrybyk

# same certificate: 200
curl --cacert $CA --cert-type P12 --cert $APP:changeit -H "Authorization: Bearer $TOKEN" \
  https://localhost:8443/api/v1/greetings/himansu
# {"message":"Hello, himansu!","language":"en","servedBy":"service-producer","callerCn":"service-consumer","callerClientId":"service-consumer",…}

# same token, another CN=service-consumer certificate (the producer's test keystore): 401
curl -s -o /dev/null -D - --cacert $CA --cert-type P12 \
  --cert service-producer/src/test/resources/ssl/service-consumer-keystore.p12:changeit \
  -H "Authorization: Bearer $TOKEN" https://localhost:8443/api/v1/greetings/himansu | grep -i www-authenticate
# WWW-Authenticate: Bearer error="invalid_token", error_description="x5t#S256 of the client certificate does not match
#  the cnf claim of the access token", error_uri="https://tools.ietf.org/html/rfc6750#section-3.1",
#  resource_metadata="https://localhost:8443/.well-known/oauth-protected-resource"

# no certificate: Keycloak refuses the client
curl -s --cacert $CA -d grant_type=client_credentials -d client_id=service-consumer $KC_MTLS/token
# {"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}

# what the producer advertises (RFC 9728)
curl -s --cacert $CA --cert-type P12 --cert $APP:changeit https://localhost:8443/.well-known/oauth-protected-resource | jq -c
# {"resource":"https://localhost:8443","bearer_methods_supported":["header"],"tls_client_certificate_bound_access_tokens":true,
#  "authorization_servers":["http://localhost:8180/realms/mtls-demo"],"scopes_supported":["greetings.read"],"resource_name":"service-producer"}
```

**Design choices and limits**

- **The thumbprint is not a secret.** It is in every token and computed from a public certificate.
  The TLS handshake proves possession of the private key (`CertificateVerify`); the token only says
  which key has to be on the other end.
- **Bound to one certificate, not to a CN.** There are two `CN=service-consumer` keystores
  ([section 4](#certificates)). Keycloak logs both in as `service-consumer`, but each token works
  only with the certificate it was fetched with. In Insomnia, use the same `.p12` for
  `localhost:8543` and `localhost:8443`.
- **Strict producer, lenient consumer.** The producer refuses plain bearer tokens
  (`mtls.require-certificate-bound-tokens=true`; `false` would accept them and still check bound
  ones). The consumer's `:9443` sees no client certificates, so it accepts plain tokens and refuses
  bound ones. That is what Spring Security's default validators do as well
  ([`X509CertificateThumbprintValidator`][X509CertificateThumbprintValidator], used with the Nimbus
  decoder); `KidJwtDecoder` replaces Nimbus, so here the check is explicit.
- **`cnf` without `x5t#S256` is refused.** A token bound to something else, such as a DPoP key
  (`cnf.jkt`), carries a proof this API can't check, so it isn't accepted as a plain bearer token.
- **Certificate rotation.** A new certificate makes the cached token useless: the producer answers
  `401` until the consumer fetches a new one. Both change only at restart here. With hot reload of
  the SSL bundle (`reload-on-update`), also drop the cached token
  (`OAuth2AuthorizedClientService#removeAuthorizedClient`).
- **TLS termination.** The resource server must see the client certificate itself; Tomcat
  terminates TLS here. Behind a gateway or mesh that terminates TLS, the proxy has to forward the
  verified certificate (e.g. Envoy's `x-forwarded-client-cert`), and the service must accept that
  header only from the proxy.
- **Keycloak's two ports.** `KC_HOSTNAME` pins every URL in the discovery document to
  `http://localhost:8180`, so `mtls_endpoint_aliases` (RFC 8705 §5) repeats the plain URLs. The
  consumer therefore gets the mTLS URL from configuration (`OAUTH_MTLS_TOKEN_URI`). In production a
  single HTTPS listener with `https-client-auth=request` serves secret-based and certificate-based
  clients alike.
- **DPoP instead?** [RFC 9449][rfc9449] binds a token to a key at the HTTP layer: the client signs a
  small JWT (`DPoP` header) for every request, and the token carries `cnf.jkt`. It survives
  TLS-terminating proxies and suits browsers and mobile apps, at the cost of a signature per request.
  Certificate binding costs nothing per request but needs the client certificate end to end.

Tests: `CertificateBoundTokenValidatorTest` and `KidJwtDecoderTest` in `oauth-jwt`; in the producer's
`MtlsIntegrationTest`, `unboundBearerTokenIsUnauthorized`, `tokenBoundToAnotherCertificateIsUnauthorized`
and `protectedResourceMetadataAdvertisesCertificateBoundTokens` (`FakeIssuer#boundToken` signs tokens
bound to the test client's certificate); in the consumer, `MtlsTokenRequestTest` runs the token request
and the Feign call against a fake mTLS server and checks that both present the same certificate, that
the token request carries no secret, and that the Feign call carries the token.

<!-- Library classes mentioned above, linked to their source at the versions this project builds with. -->

[AuthorizedClientServiceOAuth2AuthorizedClientManager]: https://github.com/spring-projects/spring-security/blob/7.1.2/oauth2/oauth2-client/src/main/java/org/springframework/security/oauth2/client/AuthorizedClientServiceOAuth2AuthorizedClientManager.java
[OAuth2AuthorizationException]: https://github.com/spring-projects/spring-security/blob/7.1.2/oauth2/oauth2-core/src/main/java/org/springframework/security/oauth2/core/OAuth2AuthorizationException.java
[RequestInterceptor]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/RequestInterceptor.java
[RestClientClientCredentialsTokenResponseClient]: https://github.com/spring-projects/spring-security/blob/7.1.2/oauth2/oauth2-client/src/main/java/org/springframework/security/oauth2/client/endpoint/RestClientClientCredentialsTokenResponseClient.java
[X509CertificateThumbprintValidator]: https://github.com/spring-projects/spring-security/blob/7.1.2/oauth2/oauth2-jose/src/main/java/org/springframework/security/oauth2/jwt/X509CertificateThumbprintValidator.java
[rfc8705]: https://www.rfc-editor.org/rfc/rfc8705
[rfc9449]: https://www.rfc-editor.org/rfc/rfc9449
[java-jwt]: https://github.com/auth0/java-jwt/tree/4.6.2
[jwks-rsa]: https://github.com/auth0/jwks-rsa-java/tree/0.24.2

[CertificateExpiredException]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/java/security/cert/CertificateExpiredException.java
[Client]: https://github.com/OpenFeign/feign/blob/13.6.1/core/src/main/java/feign/Client.java
[FeignClient]: https://github.com/spring-cloud/spring-cloud-openfeign/blob/v5.0.4/spring-cloud-openfeign-core/src/main/java/org/springframework/cloud/openfeign/FeignClient.java
[Http11Processor]: https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/coyote/http11/Http11Processor.java
[HttpClient]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.net.http/share/classes/java/net/http/HttpClient.java
[KeyManager]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/KeyManager.java
[LdapName]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.naming/share/classes/javax/naming/ldap/LdapName.java
[NioEndpoint]: https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/tomcat/util/net/NioEndpoint.java
[SecureNioChannel]: https://github.com/apache/tomcat/blob/11.0.27/java/org/apache/tomcat/util/net/SecureNioChannel.java
[SecureRandom]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/java/security/SecureRandom.java
[SSLContext]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLContext.java
[SSLEngine]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLEngine.java
[SSLHandshakeException]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLHandshakeException.java
[TrustManager]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/TrustManager.java
