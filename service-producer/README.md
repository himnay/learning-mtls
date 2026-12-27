# <span style="color:hsl(3,80%,58%)">service-producer — mTLS + OAuth 2.0 REST Provider</span>

<a id="table-of-contents"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-table-of-contents"><img src="images/icons/heading/README/00-table-of-contents.svg" height="36" align="middle" alt="Table of contents"></a></span>

1. 🧰 [Stack](#stack)
2. 🎯 [What this service does](#what-this-service-does)
3. ✨ [Features used](#features-used)
4. 🔐 [How mutual TLS is enforced](#how-mutual-tls-is-enforced) — concepts: [Security, TLS & encryption](../README.md#security-goals)
5. 🗄️ [Database — PostgreSQL + Flyway](#database)
6. 🔑 [Encrypted DB password — Jasypt `ENC(...)`](#encrypted-db-password)
    - 6.1 [Configuration](#jasypt-configuration)
    - 6.2 [How decryption works at startup](#how-decryption-works)
    - 6.3 [What is inside `ENC(...)`](#inside-enc)
    - 6.4 [Crypto building blocks explained](#crypto-building-blocks)
    - 6.5 [Encrypt / decrypt a value](#encrypt-decrypt-a-value)
    - 6.6 [Rotating the DB password](#rotating-the-db-password)
    - 6.7 [Troubleshooting](#jasypt-troubleshooting)
7. 🌐 [API](#api)
8. ⚙️ [Configuration reference](#configuration-reference)
9. 🚀 [Running locally](#running-locally)
10. 🧪 [Testing](#testing)
11. 📁 [Project layout](#project-layout)
12. ⚠️ [Production notes](#production-notes)
13. ❓ [Q&A](#qa)
    - 13.1 [How do I create a keystore and a truststore from a CA-issued `.crt` file?](#qa-keystore-from-crt)
    - 13.2 [Does the CA email me the private key?](#qa-ca-private-key)
    - 13.3 [Does a service need a keystore if it only calls another service, or only serves one?](#qa-keystore-by-role)
    - 13.4 [How can a service make HTTPS calls without a keystore, and why does mTLS need one?](#qa-https-without-keystore)
    - 13.5 [Do two services calling each other over mTLS need to swap truststores, or can they share one?](#qa-shared-truststore)
    - 13.6 [What is a private key, how do you create one, and what's inside it?](#qa-private-key)
    - 13.7 [What is Venafi used for, and does it create the certificate, private key and public key?](#qa-venafi)
    - 13.8 [What is a CSR, in detail?](#qa-csr)
    - 13.9 [What is signing during the TLS handshake, and why does it need a private key?](#qa-handshake-signing)

<a id="stack"></a>
## <span style="color:hsl(278,80%,58%)">1. 🧰 <a name="h-01-stack"><img src="images/icons/heading/README/01-stack.svg" height="36" align="middle" alt="Stack"></a></span>

<img src="images/tables/README/stack.webp" width="860" alt="Table: Stack (Java, Spring Boot, Web, TLS, Persistence, Migrations, Secret encryption, OAuth 2.0, Boilerplate, Dev loop, Tests, Build)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Stack -->
| Component         | Version / Detail                                                        |
|-------------------|-------------------------------------------------------------------------|
| Java              | 27 (`maven.compiler.release` from super-pom; needs JDK 27+)             |
| Spring Boot       | 4.1.2 (via `learning-mtls` → `super-pom`)                               |
| Web               | Spring MVC on embedded Tomcat, HTTPS only (port `8443`)                 |
| TLS               | Spring Boot SSL bundles, PKCS12, TLS 1.3 / 1.2                          |
| Persistence       | Spring Data JDBC + PostgreSQL 19, HikariCP                              |
| Migrations        | Flyway 12 (`spring-boot-starter-flyway` + `flyway-database-postgresql`) |
| Secret encryption | Jasypt Spring Boot 4.0.4 (`PBEWITHHMACSHA512ANDAES_256`)                |
| OAuth 2.0         | Spring Security 7.1 resource server; tokens from Keycloak 26.8, validated by `kid` with Auth0 java-jwt + jwks-rsa ([`oauth-jwt`](../oauth-jwt/README.md)) |
| Boilerplate       | Lombok + Java records                                                   |
| Dev loop          | Spring Boot DevTools (auto-restart)                                     |
| Tests             | JUnit Jupiter 6, Testcontainers 2 (PostgreSQL), RestClient              |
| Build             | Maven 3.9+                                                              |

</details>

<a id="what-this-service-does"></a>
## <span style="color:hsl(56,80%,50%)">2. 🎯 <a name="h-02-what-this-service-does"><img src="images/icons/heading/README/02-what-this-service-does.svg" height="36" align="middle" alt="What this service does"></a></span>

`service-producer` is the **server side** of the mTLS pair. It exposes one REST endpoint that
returns a localised greeting read from PostgreSQL. It accepts a connection **only** when the
caller presents a client certificate that

1. chains to the demo root CA in its truststore (checked by Tomcat during the TLS handshake), and
2. carries an allow-listed Common Name — `service-consumer` (checked by a servlet filter).

Each greeting request must also carry a Keycloak access token for `service-producer` (`aud`) with
scope `greetings.read`, checked by Spring Security ([4.2](#layers-of-checks)). The token must be
**bound to the client certificate** of the same connection (RFC 8705): its `cnf.x5t#S256` claim is
that certificate's SHA-256 thumbprint, so a copied token fails with any other certificate
([root README, 20.10](../README.md#oauth2-rfc8705)).

<img src="images/diagrams/readme-01-what-this-service-does.jpg" width="1000" alt="What this service does">

The handshake itself, message by message, is in the [root README, 10.5](../README.md#the-mtls-handshake).

<a id="features-used"></a>
## <span style="color:hsl(193,80%,58%)">3. ✨ <a name="h-03-features-used"><img src="images/icons/heading/README/03-features-used.svg" height="36" align="middle" alt="Features used"></a></span>

<img src="images/tables/README/features-used.webp" width="671" alt="Table: Features used (Spring Boot SSL bundle (spring.ssl.bundle.jks.service-producer), server.ssl.client-auth: need, CN allow-list filter, OAuth 2.0 resource server, @ConfigurationProperties record, Spring Data JDBC …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Features used -->
| Feature | Where | Why |
|---|---|---|
| **Spring Boot SSL bundle** (`spring.ssl.bundle.jks.service-producer`) | `application.yml` | One named bundle holds keystore + truststore + protocol options; the server references it via `server.ssl.bundle`. |
| **`server.ssl.client-auth: need`** | `application.yml` | Makes Tomcat *require* a client cert; untrusted or missing certs fail in the handshake — no HTTP request is ever produced. |
| **CN allow-list filter** | `filter/ClientCertificateFilter` | Transport trust ≠ authorization. Any cert from the CA passes TLS; only listed CNs reach the controller (others get `403`). Ordered before Spring Security. |
| **OAuth 2.0 resource server** | `config/SecurityConfig` | Every greeting call also needs a Keycloak access token: `aud` = `service-producer`, scope `greetings.read`. `KidJwtDecoder` (module `oauth-jwt`) picks the verification key by the token's `kid`; `CertificateBoundTokenValidator` accepts only tokens bound to the caller's certificate (RFC 8705), and the RFC 9728 metadata at `/.well-known/oauth-protected-resource` says so. Stateless, no CSRF (bearer tokens, no cookies). |
| **[`@ConfigurationProperties`][ConfigurationProperties] record** | `config/MtlsProperties` | Immutable, type-safe binding of `mtls.allowed-client-cns` and `mtls.require-certificate-bound-tokens`. |
| **Spring Data JDBC with a record entity** | `entites/GreetingTemplate`, `repository/GreetingTemplateRepository` | Zero-boilerplate read model; no JPA/Hibernate needed for a lookup table. |
| **Flyway migrations** | `src/main/resources/db/migration` | Schema (`V1`) and seed data (`V2`) are versioned and applied on startup. |
| **Jasypt `ENC(...)`** | `spring.datasource.password` | DB password is stored encrypted in YAML; decrypted in memory at startup with a master key supplied via env. |
| **RFC 9457 Problem Details** | `spring.mvc.problemdetails.enabled` | Unknown language → `404` with `application/problem+json`. |
| **Lombok** | [`@RequiredArgsConstructor`][RequiredArgsConstructor], [`@Slf4j`][Slf4j] | Constructor injection and loggers without boilerplate. |
| **Records** | DTOs, entity, config properties | Immutable data carriers with generated accessors/equals/hashCode. |
| **DevTools** | root `pom.xml` (runtime, optional) | Auto-restart on recompile during `spring-boot:run`; excluded from the packaged jar. |
| **Actuator `info` / `health`** | `management.*`, `info.app.*` | Build, git, Java, OS and app metadata at `/actuator/info`. |
| **Custom banner** | `src/main/resources/banner.txt` | Shows service name, Boot/Java versions, port and client-auth mode at startup. |

</details>

<a id="how-mutual-tls-is-enforced"></a>
## <span style="color:hsl(331,80%,58%)">4. 🔐 <a name="h-04-how-mutual-tls-is-enforced"><img src="images/icons/heading/README/04-how-mutual-tls-is-enforced.svg" height="36" align="middle" alt="How mutual TLS is enforced"></a></span>

### <span style="color:hsl(20,80%,58%)">4.1 Key material</span>

This module's own identity is `CN=service-producer`. The two test keystores hold the identities of the
clients the integration test plays:

<img src="images/tables/README/key-material.webp" width="700" alt="Table: Key material (src/main/resources/ssl/service-producer-keystore.p12, src/main/resources/ssl/truststore.p12, src/test/resources/ssl/service-consumer-keystore.p12, src/test/resources/ssl/service-unknown-keystore.p12)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Key material -->
| File | Contains | Used for |
|---|---|---|
| `src/main/resources/ssl/service-producer-keystore.p12` | private key + cert `CN=service-producer` (SAN `localhost`, `127.0.0.1`, `service-producer`) + CA cert | Server identity presented to callers |
| `src/main/resources/ssl/truststore.p12` | demo root CA certificate only | Validating client certificates |
| `src/test/resources/ssl/service-consumer-keystore.p12` | key + cert `CN=service-consumer`, issued by **this** module's script. It's a separate key pair from the consumer module's own keystore | Integration test: allowed client |
| `src/test/resources/ssl/service-unknown-keystore.p12` | CA-signed, `CN=service-unknown` | Integration test: trusted but forbidden |

</details>

Regenerate with this module's own script (shares the root CA in `../certs/out` with the consumer's script):

```bash
service-producer/src/main/resources/ssl/generate-certs.sh
```

It creates the CA on first run, issues `service-producer` (main) plus the two test-client
identities (test), and rebuilds `truststore.p12`. The script is excluded from the jar.
What a keystore, truststore, certificate and PKCS#12 are — and how the handshake uses them —
is explained in [root README — PKI, keystores, TLS handshake](../README.md#pki).

<a id="layers-of-checks"></a>
### <span style="color:hsl(80,80%,50%)">4.2 The checks, in order</span>

A request passes three components, and each one rejects something the one before it can't see:

<img src="images/tables/README/the-checks-in-order.webp" width="860" alt="Table: The checks, in order (L4 / TLS, L7 / HTTP, L7 / OAuth 2.0, L7 / OAuth 2.0, L7 / OAuth 2.0)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: The checks, in order -->
| Layer | Component | Rejects | Result for caller |
|---|---|---|---|
| L4 / TLS | Tomcat + `client-auth: need` | no client cert, self-signed cert, cert from another CA, expired cert | handshake failure (`curl` exit 56, Java [`SSLHandshakeException`][SSLHandshakeException]) |
| L7 / HTTP | `ClientCertificateFilter` | CA-signed cert whose CN is not in `mtls.allowed-client-cns` | `403 Forbidden` |
| L7 / OAuth 2.0 | Spring Security + `KidJwtDecoder` | no token; bad signature or unknown `kid`; wrong `iss`/`aud`; expired | `401` with `WWW-Authenticate: Bearer error="invalid_token"` |
| L7 / OAuth 2.0 | `CertificateBoundTokenValidator`, run by `KidJwtDecoder` | token without `cnf.x5t#S256`, or bound to another certificate (RFC 8705) | `401` with `WWW-Authenticate: Bearer error="invalid_token"` |
| L7 / OAuth 2.0 | `SecurityConfig` | valid token without scope `greetings.read` | `403` (`insufficient_scope`) |

</details>

Tomcat's check is standard X.509 path validation ([root README, 7.4](../README.md#path-validation)) against `truststore.p12`. It walks the
presented cert's issuer chain and confirms it ends at the demo root CA entry. It then checks that
every cert in the chain is correctly signed and within its validity period, and that the leaf's key
usage / extended key usage allow TLS client authentication. That's all it checks: **it has no
notion of the Common Name**, and it does no hostname matching for client certs. A
trusted-but-unauthorized cert like `service-unknown` (§4.1) passes the handshake without issue;
identity/authorization is entirely the filter's job, one layer up.

The filter reads the verified chain from the standard servlet attribute
`jakarta.servlet.request.X509Certificate`, extracts the CN via [`LdapName`][LdapName], and stores it as
request attribute `mtls.client.cn` so the controller can echo `callerCn`.
`/actuator/health` and the paths below it are exempt from the CN check (the TLS layer still applies);
`/actuator/info` is not.
Neither needs a token. The filter runs before Spring Security, so an unknown CN gets `403` even with a
valid token. The full token flow is in the [root README, section 20](../README.md#oauth2).

<a id="database"></a>
## <span style="color:hsl(165,80%,45%)">5. 🗄️ <a name="h-05-database-postgresql-flyway"><img src="images/icons/heading/README/05-database-postgresql-flyway.svg" height="36" align="middle" alt="Database — PostgreSQL + Flyway"></a></span>

PostgreSQL runs from the root [docker-compose.postgres.yml](../docker-compose.postgres.yml) (PostgreSQL 19, host port **5432**), and all my projects share it. The tables are in the schema `mtls`.
The container starts with an empty database; **Flyway owns the schema**.

<img src="images/tables/README/database-postgresql-flyway.webp" width="700" alt="Table: Database — PostgreSQL + Flyway (V1__create_greeting_template.sql, V2__seed_greeting_template.sql)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Database — PostgreSQL + Flyway -->
| Migration | Purpose |
|---|---|
| `V1__create_greeting_template.sql` | `greeting_template(language_code PK, template, created_at)` with a CHECK that `template` contains `%s` |
| `V2__seed_greeting_template.sql`   | Seeds `en`, `fr`, `es`, `de`, `hi` |

</details>

Add a language without code changes. No restart is needed, because every request reads the table:

```bash
docker exec -e PGOPTIONS='-c search_path=mtls' shared-postgres psql -U admin -d postgres \
  -c "INSERT INTO greeting_template (language_code, template) VALUES ('it', 'Ciao, %s!');"
```

To keep it reproducible, ship the row as a new migration instead (e.g. `V3__add_italian.sql`).

<a id="encrypted-db-password"></a>
## <span style="color:hsl(240,80%,65%)">6. 🔑 <a name="h-06-encrypted-db-password-jasypt-enc"><img src="images/icons/heading/README/06-encrypted-db-password-jasypt-enc.svg" height="36" align="middle" alt="Encrypted DB password — Jasypt ENC(...)"></a></span>

<a id="jasypt-configuration"></a>
### <span style="color:hsl(20,80%,58%)">6.1 Configuration</span>

```yaml
spring:
  datasource:
    password: ENC(STJgcxInBJnEC6OpBxJVEgxPsj4ZujHoDWVHZFtRPCqlg0wHKZK0bJHlgH9cC9tV)

jasypt:
  encryptor:
    password: ${JASYPT_ENCRYPTOR_PASSWORD}      # master key — env only, never in git
    algorithm: PBEWITHHMACSHA512ANDAES_256
    key-obtention-iterations: 1000
    iv-generator-classname: org.jasypt.iv.RandomIvGenerator
```

<img src="images/tables/README/configuration.webp" width="700" alt="Table: Configuration (Plaintext DB password, Master key (JASYPT_ENCRYPTOR_PASSWORD))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Configuration -->
| Value | Demo setting |
|---|---|
| Plaintext DB password | `admin` (same as `docker-compose.yml`) |
| Master key (`JASYPT_ENCRYPTOR_PASSWORD`) | `mtls-demo-master-key` |

</details>

The master key has **no default**. If the env var is missing, Spring leaves the placeholder
unresolved, Jasypt uses the literal text `${JASYPT_ENCRYPTOR_PASSWORD}` as the key, decryption
fails and startup aborts. A misconfigured deployment therefore never falls back silently to a known
key, but the error looks the same as a wrong key ([6.7](#jasypt-troubleshooting)). In an IDE, add
the variable to the run configuration's environment (IntelliJ: *Run → Edit Configurations… →
ProducerApplication → Environment variables*).

<a id="how-decryption-works"></a>
### <span style="color:hsl(80,80%,50%)">6.2 How decryption works at startup</span>

Spring Boot itself has no built-in property decryption; `jasypt-spring-boot-starter` plugs
into the [`Environment`][Environment] so decryption is transparent to every consumer of a property
([`@Value`][Value], [`@ConfigurationProperties`][ConfigurationProperties], auto-configuration).

<img src="images/diagrams/readme-02-how-decryption-works-at-startup.jpg" width="1000" alt="How decryption works at startup">

1. **Auto-configuration** — the starter registers
   [`EnableEncryptablePropertiesBeanFactoryPostProcessor`][EnableEncryptablePropertiesBeanFactoryPostProcessor], which runs before any application bean
   and wraps each [`PropertySource`][PropertySource] (application.yml, env vars, system props, …).
2. **Detection** — on every `getProperty(...)`, the wrapper asks the
   [`EncryptablePropertyDetector`][EncryptablePropertyDetector] whether the raw value is wrapped in `ENC(` … `)`.
   Plain values pass through untouched.
3. **Resolution** — the [`EncryptablePropertyResolver`][EncryptablePropertyResolver] strips the wrapper and hands the Base64
   payload to the [`StringEncryptor`][StringEncryptor] bean (`jasyptStringEncryptor`, built from `jasypt.encryptor.*`).
4. **Decryption** — see 6.3. The result is cached, so decryption runs once per property.
5. **Use** — [`DataSourceProperties`][DataSourceProperties] receives the plaintext, HikariCP opens connections and
   Flyway runs. The plaintext lives **only in JVM memory**; it is never written back to disk.

<a id="inside-enc"></a>
### <span style="color:hsl(300,70%,60%)">6.3 What is inside `ENC(...)`</span>

Algorithm `PBEWITHHMACSHA512ANDAES_256` = Password-Based Encryption: derive an AES-256 key
from the master key with PBKDF2-HMAC-SHA512, then encrypt with AES in CBC mode.

The Base64 payload of our value decodes to **48 bytes**:

```
┌──────────── 16 bytes ───────────┬──────────── 16 bytes ───────────┬──────────── 16 bytes ───────────┐
│ salt (random, per encryption)   │ IV (random, RandomIvGenerator)  │ AES-256-CBC ciphertext          │
│                                 │                                 │ "admin" + PKCS#5 padding        │
└─────────────────────────────────┴─────────────────────────────────┴─────────────────────────────────┘
```

<img src="images/tables/README/what-is-inside-enc.webp" width="700" alt="Table: What is inside ENC(...) (1, 2, 3, 4, 5)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What is inside ENC(...) -->
| Step | Encrypt (CLI / plugin) | Decrypt (application startup) |
|---|---|---|
| 1 | generate random 16-byte **salt** | read first 16 bytes → salt |
| 2 | generate random 16-byte **IV** | read next 16 bytes → IV |
| 3 | key = PBKDF2-HMAC-SHA512(master key, salt, 1000 iterations) → 256-bit | same derivation → same key |
| 4 | ciphertext = AES-256-CBC(key, IV, plaintext) | plaintext = AES-256-CBC⁻¹(key, IV, ciphertext) |
| 5 | output Base64(salt ‖ IV ‖ ciphertext) → wrap in `ENC(...)` | — |

</details>

Consequences:

- **Same plaintext, different ciphertext every time** (random salt + IV) — you cannot tell
  whether two `ENC(...)` values hide the same password.
- **Security rests entirely on the master key.** Anyone with the ciphertext *and*
  `JASYPT_ENCRYPTOR_PASSWORD` can decrypt. Keep the key out of git, images and logs.
- `key-obtention-iterations` and `iv-generator-classname` must match between encryption and
  decryption, otherwise startup fails with [`DecryptionException`][DecryptionException].

<a id="crypto-building-blocks"></a>
### <span style="color:hsl(45,80%,50%)">6.4 Crypto building blocks explained</span>

`PBEWITHHMACSHA512ANDAES_256` is a recipe made of several standard primitives. Each one
solves a specific problem:

<img src="images/tables/README/crypto-building-blocks-explained.webp" width="671" alt="Table: Crypto building blocks explained (Master key (password), PBE (Password-Based Encryption, PKCS#5 v2), PBKDF2 (Key Derivation Function), HMAC-SHA512, Salt, Iterations (key-obtention-iterations), AES-256, CBC …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Crypto building blocks explained -->
| Building block | What it is | Problem it solves | Value here |
|---|---|---|---|
| **Master key** (password) | Human-chosen secret, `JASYPT_ENCRYPTOR_PASSWORD` | Something only the operator knows | `mtls-demo-master-key` |
| **PBE** (Password-Based Encryption, PKCS#5 v2) | Scheme that turns a password into a cipher key | Passwords are short, low-entropy and not the right length for AES | — |
| **PBKDF2** (Key Derivation Function) | Runs a PRF many times over *password + salt* to produce key bytes | Makes each password guess expensive for an attacker | 1 000 iterations |
| **HMAC-SHA512** | Keyed hash used as PBKDF2's pseudo-random function | Mixes password and salt irreversibly; SHA-512 gives plenty of output bits | — |
| **Salt** | Random bytes stored *in clear* next to the ciphertext | Same password + different salt → different key, so pre-computed (rainbow-table) attacks and cross-value comparisons are useless | 16 random bytes per encryption |
| **Iterations** (`key-obtention-iterations`) | Number of PBKDF2 rounds | Slows brute force linearly (1 000 rounds = 1 000× the work per guess) | 1 000. Raise it in production: OWASP suggests 210 000 for PBKDF2-HMAC-SHA512, and it only runs once per property at startup |
| **AES-256** | Symmetric block cipher, 128-bit blocks, 256-bit key | Actual confidentiality of the data | key from PBKDF2 |
| **CBC mode** (Cipher Block Chaining) | Each plaintext block is XOR-ed with the previous ciphertext block before encryption | Identical plaintext blocks don't produce identical ciphertext blocks | — |
| **IV** (Initialisation Vector) | Random "previous block" for the first CBC block, stored in clear | Same key + same plaintext → different ciphertext; hides repeated values | 16 random bytes ([`RandomIvGenerator`][RandomIvGenerator]) |
| **PKCS#5/#7 padding** | Pads plaintext to a multiple of 16 bytes | AES-CBC only encrypts whole blocks | `admin` (5 B) + 11 pad bytes = 16 B |
| **Base64** | Binary-to-text encoding | Lets the bytes live inside YAML | 48 bytes → 64 chars |

</details>

**Salt vs IV** — both are random, public and stored with the ciphertext, but they feed
different stages: the **salt** changes the *key* (KDF input); the **IV** changes the
*encryption* under that key (cipher input). Neither needs to be secret — only unique/unpredictable.

**Why not just hash the password?** Hashing is one-way; the application needs the *original*
DB password to log in to PostgreSQL, so it must be reversible → encryption, not hashing.

**What this protects against / what it does not**

<img src="images/tables/README/protects-does-not-protect.webp" width="700" alt="Table: ✅ Protects, ❌ Does not protect (Password leaking through git history, code review, screenshots, CI logs of application.yml, Accidental exposure of config files or container images, Offline brute force being …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| ✅ Protects | ❌ Does not protect |
|---|---|
| Password leaking through git history, code review, screenshots, CI logs of `application.yml` | An attacker who also has `JASYPT_ENCRYPTOR_PASSWORD` |
| Accidental exposure of config files or container images | Heap dumps / debuggers on the running JVM (plaintext is in memory) |
| Offline brute force being cheap (salt + iterations) | A weak master key — choose a long random one |

</details>

<a id="encrypt-decrypt-a-value"></a>
### <span style="color:hsl(165,80%,45%)">6.5 Encrypt / decrypt a value</span>

Encrypt (paste `OUTPUT` into `ENC(...)`):

```bash
java -cp ~/.m2/repository/org/jasypt/jasypt/1.9.3/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI \
  input='new-db-password' password="$JASYPT_ENCRYPTOR_PASSWORD" \
  algorithm=PBEWITHHMACSHA512ANDAES_256 \
  ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator keyObtentionIterations=1000
```

Decrypt (verify what a committed value contains):

```bash
java -cp ~/.m2/repository/org/jasypt/jasypt/1.9.3/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI \
  input='STJgcxInBJnEC6OpBxJVEgxPsj4ZujHoDWVHZFtRPCqlg0wHKZK0bJHlgH9cC9tV' \
  password="$JASYPT_ENCRYPTOR_PASSWORD" \
  algorithm=PBEWITHHMACSHA512ANDAES_256 \
  ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator keyObtentionIterations=1000
# ----OUTPUT----
# admin
```

- Pass only the text inside `ENC(` … `)`.
- Algorithm, IV generator and iterations must be the ones used to encrypt. Any mismatch fails with
  `EncryptionOperationNotPossibleException`.
- The online Jasypt tools we tried (javainuse, rundevelrun, 8gwifi) can't decrypt this format: they
  assume a different algorithm or don't read the random IV from the value. Decrypt locally, and never
  paste a real master key into a website.

<a id="rotating-the-db-password"></a>
### <span style="color:hsl(0,70%,60%)">6.6 Rotating the DB password</span>

1. Change the password in PostgreSQL (`ALTER ROLE admin PASSWORD '…'`), then in `docker-compose.yml` / your
   secret store. `POSTGRES_PASSWORD` only applies when the volume is first initialised, so `ALTER ROLE` is
   what actually changes it.
2. Encrypt the new value with the **same** master key (6.5) and replace the `ENC(...)` value.
3. Restart the service.

To rotate the **master key**, decrypt every `ENC(...)` value with the old key, re-encrypt with
the new key, then deploy with the new `JASYPT_ENCRYPTOR_PASSWORD`.

<a id="jasypt-troubleshooting"></a>
### <span style="color:hsl(260,60%,65%)">6.7 Troubleshooting</span>

<img src="images/tables/README/troubleshooting.webp" width="700" alt="Table: Troubleshooting (APPLICATION FAILED TO START · Failed to bind properties under 'spring.datasource.password' to java.lang.String, password authentication failed for user &quot;mtls&quot;)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Troubleshooting -->
| Symptom | Cause |
|---|---|
| `APPLICATION FAILED TO START` · `Failed to bind properties under 'spring.datasource.password' to java.lang.String` | `JASYPT_ENCRYPTOR_PASSWORD` **unset or wrong**, or algorithm / IV generator / iterations differ from those used to encrypt. Unset and wrong look identical, because an unset variable leaves the literal `${JASYPT_ENCRYPTOR_PASSWORD}` as the key |
| `password authentication failed for user "mtls"` | Decryption worked but the plaintext does not match the DB password |

</details>

The real cause is only logged at debug level. To see it, start with
`LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_BOOT_DIAGNOSTICS=debug` (or
`--logging.level.org.springframework.boot.diagnostics=debug`). The output then shows
`DecryptionException: Unable to decrypt property: ENC(…) … Decryption of Properties failed, make sure
encryption/decryption passwords match`, caused by `EncryptionOperationNotPossibleException`.

<a id="api"></a>
## <span style="color:hsl(300,70%,60%)">7. 🌐 <a name="h-07-api"><img src="images/icons/heading/README/07-api.svg" height="36" align="middle" alt="API"></a></span>

### <span style="color:hsl(20,80%,58%)">`GET /api/v1/greetings/{name}?lang={code}`</span>

<img src="images/tables/README/get-api-v1-greetings-name-lang-code.webp" width="700" alt="Table: GET /api/v1/greetings/{name}?lang={code} (name, lang, Authorization)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: GET /api/v1/greetings/{name}?lang={code} -->
| Param | In | Default | Description |
|---|---|---|---|
| `name` | path | — | Name to greet |
| `lang` | query | `en` | `language_code` in `greeting_template` |
| `Authorization` | header | — | `Bearer <access token>` from Keycloak with scope `greetings.read`, bound to this connection's client certificate (RFC 8705) |

</details>

**200**

```json
{
  "message": "Bonjour, himansu !",
  "language": "fr",
  "servedBy": "service-producer",
  "callerCn": "service-consumer",
  "callerClientId": "service-consumer",
  "timestamp": "2026-09-23T18:41:56.691413916Z"
}
```

<img src="images/tables/README/status-when.webp" width="700" alt="Table: Status, When (200, 401, 403, 404, (handshake failure))">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Status | When |
|---|---|
| `200` | Allowed client, valid token, language exists. `callerCn` comes from the certificate, `callerClientId` from the token's `azp` |
| `401` | No token, a token that fails validation, or one not bound to this connection's client certificate (`WWW-Authenticate` says why) |
| `403` | Trusted cert, CN not allow-listed. The body is Spring Boot's default error JSON (`application/json`), not a problem detail, because the filter rejects the request before Spring MVC. Also: valid token without scope `greetings.read` |
| `404` | Unknown `lang` (`application/problem+json`, `detail`: `No greeting template for language 'xx'`) |
| *(handshake failure)* | No / untrusted client certificate: TLS alert, no HTTP response |

</details>

Actuator (a client cert is always required): `GET /actuator/health` accepts any CA-signed cert
because it's exempt from the CN check. `GET /actuator/info` needs an allow-listed CN.
`GET /.well-known/oauth-protected-resource` (RFC 9728) needs an allow-listed CN but no token. It
names the Keycloak realm as authorization server, scope `greetings.read`, and
`tls_client_certificate_bound_access_tokens: true`.

<a id="configuration-reference"></a>
## <span style="color:hsl(30,80%,55%)">8. ⚙️ <a name="h-08-configuration-reference"><img src="images/icons/heading/README/08-configuration-reference.svg" height="36" align="middle" alt="Configuration reference"></a></span>

<img src="images/tables/README/configuration-reference.webp" width="860" alt="Table: Configuration reference (JASYPT_ENCRYPTOR_PASSWORD, DB_HOST / DB_PORT / DB_NAME, DB_USERNAME, SPRING_DATASOURCE_PASSWORD, SSL_KEYSTORE_LOCATION, SSL_TRUSTSTORE_LOCATION, KEYSTORE_PASSWORD / …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Configuration reference -->
| Env var | Default | Purpose |
|---|---|---|
| `JASYPT_ENCRYPTOR_PASSWORD` | *(required)* | Master key to decrypt `ENC(...)` values |
| `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_DB` | `localhost` / `5432` / `postgres` | JDBC URL parts |
| `POSTGRES_USER` | `admin` | DB user |
| `SPRING_DATASOURCE_PASSWORD` | `ENC(...)` in `application.yml` | Overrides the DB password, plain or `ENC(...)` (env values are decrypted too) |
| `SSL_KEYSTORE_LOCATION` | `classpath:ssl/service-producer-keystore.p12` | Override to `file:/path` for mounted secrets |
| `SSL_TRUSTSTORE_LOCATION` | `classpath:ssl/truststore.p12` | Same |
| `KEYSTORE_PASSWORD` / `TRUSTSTORE_PASSWORD` | `changeit` | Store passwords |
| `OAUTH_ISSUER_URI` | `http://localhost:8180/realms/mtls-demo` | Token issuer: `iss` must match; discovery + JWKS are read from here |
| `MTLS_REQUIRE_CERTIFICATE_BOUND_TOKENS` | `true` | `false` also accepts tokens without `cnf`; bound tokens are still checked against the certificate |

</details>

<img src="images/tables/README/property-value.webp" width="700" alt="Table: Property, Value (server.port, spring.security.oauth2.resourceserver.jwt.issuer-uri, spring.security.oauth2.resourceserver.jwt.audiences, server.ssl.client-auth, mtls.allowed-client-cns, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Property | Value |
|---|---|
| `server.port` | `8443` |
| `spring.security.oauth2.resourceserver.jwt.issuer-uri` | `${OAUTH_ISSUER_URI:…}` |
| `spring.security.oauth2.resourceserver.jwt.audiences` | `service-producer` |
| `server.ssl.client-auth` | `need` |
| `mtls.allowed-client-cns` | `[service-consumer]` |
| `mtls.require-certificate-bound-tokens` | `${MTLS_REQUIRE_CERTIFICATE_BOUND_TOKENS:true}` |

</details>

<a id="running-locally"></a>
## <span style="color:hsl(200,80%,55%)">9. 🚀 <a name="h-09-running-locally"><img src="images/icons/heading/README/09-running-locally.svg" height="36" align="middle" alt="Running locally"></a></span>

```bash
# from the repo root
docker compose -f docker-compose.postgres.yml up -d --wait   # PostgreSQL 19 on :5432
docker compose up -d --wait                      # Keycloak on :8180 and :8543 (mTLS)
mvn install -DskipTests                          # first, and after oauth-jwt changes: the run below reads oauth-jwt from ~/.m2

cd service-producer
export JASYPT_ENCRYPTOR_PASSWORD=mtls-demo-master-key
mvn spring-boot:run                              # DevTools restarts on recompile
```

In an IDE, set the same variable in the run configuration ([6.1](#jasypt-configuration)).

Smoke test with `curl`. The PEM files live in `certs/out` at the repo root, which is git-ignored; on a fresh clone,
create them first ([root README → Quick start](../README.md#quick-start), step 3):

```bash
cd certs/out                                     # at the repo root
# service-consumer's token, fetched with the same certificate on Keycloak's mTLS port, so bound to it (RFC 8705)
TOKEN=$(curl -s --cacert ca.crt --cert service-consumer.crt --key service-consumer.key \
  -d grant_type=client_credentials -d client_id=service-consumer -d scope=greetings.read \
  https://localhost:8543/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
# allowed
curl --cacert ca.crt --cert service-consumer.crt --key service-consumer.key \
     -H "Authorization: Bearer $TOKEN" "https://localhost:8443/api/v1/greetings/himansu?lang=fr"
# 401 — right certificate, no token
curl --cacert ca.crt --cert service-consumer.crt --key service-consumer.key \
     -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/v1/greetings/x
# 401 — right certificate, token without cnf (insomnia-client logs in with a secret, so its token isn't bound)
UNBOUND=$(curl -s -u insomnia-client:insomnia-client-secret -d grant_type=client_credentials -d scope=greetings.read \
  http://localhost:8180/realms/mtls-demo/protocol/openid-connect/token | jq -r .access_token)
curl --cacert ca.crt --cert service-consumer.crt --key service-consumer.key -H "Authorization: Bearer $UNBOUND" \
     -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/v1/greetings/x
# 403 — trusted CA, wrong CN (the token doesn't help)
curl --cacert ca.crt --cert service-unknown.crt --key service-unknown.key -H "Authorization: Bearer $TOKEN" \
     -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/v1/greetings/x
# handshake failure — no client cert
curl --cacert ca.crt https://localhost:8443/api/v1/greetings/x
# curl: (56) … tlsv13 alert certificate required
```

<a id="testing"></a>
## <span style="color:hsl(120,60%,45%)">10. 🧪 <a name="h-10-testing"><img src="images/icons/heading/README/10-testing.svg" height="36" align="middle" alt="Testing"></a></span>

```bash
mvn -pl service-producer -am verify  # needs a Docker daemon (Testcontainers); -am builds oauth-jwt too
```

`MtlsIntegrationTest` starts the app on a random HTTPS port against a Testcontainers
`postgres:19` (Flyway applies V1/V2). It sets `jasypt.encryptor.password` itself, so no env var
is needed. Keycloak isn't needed either: `FakeIssuer` (test-jar of [`oauth-jwt`](../oauth-jwt/README.md))
serves a discovery document and a JWKS on a random port, the test points `issuer-uri` at it, and
signs the tokens, bound to the test client's certificate (`FakeIssuer#boundToken`, thumbprint taken
from the test keystore). So the real `KidJwtDecoder` fetches keys by `kid` over HTTP. Client identities
come from `src/test/resources/ssl`, and the main `truststore.p12` doubles as the clients'
truststore. Because the class name ends in `Test`, Surefire runs it in the `test` phase, so
`mvn test` needs Docker as well. It asserts:

<img src="images/tables/README/testing.webp" width="934" alt="Table: Testing (allowListedClientReceivesGreetingFromDatabase, unknownLanguageIsNotFound, trustedButNotAllowListedClientIsForbidden, missingAccessTokenIsUnauthorized, tokenWithoutGreetingsScopeIsForbidden, …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Testing -->
| Test | Client identity | Token | Expected |
|---|---|---|---|
| `allowListedClientReceivesGreetingFromDatabase` | `service-consumer` | bound, `greetings.read` | `200`, `"Bonjour, mtls !"` from DB, `callerClientId` |
| `unknownLanguageIsNotFound` | `service-consumer` | bound | `404` |
| `trustedButNotAllowListedClientIsForbidden` | `service-unknown` | bound to `service-consumer` | `403` |
| `missingAccessTokenIsUnauthorized` | `service-consumer` | none | `401` |
| `tokenWithoutGreetingsScopeIsForbidden` | `service-consumer` | bound, scope `profile` | `403` |
| `tokenForAnotherAudienceIsUnauthorized` | `service-consumer` | bound, `aud` = `service-consumer` | `401`, `The aud claim is not valid` |
| `tokenWithUnknownKidIsUnauthorized` | `service-consumer` | `kid` not in the JWKS | `401`, `No signing key with kid` |
| `unboundBearerTokenIsUnauthorized` | `service-consumer` | valid, but no `cnf` | `401`, `not certificate-bound`, `resource_metadata` in `WWW-Authenticate` |
| `tokenBoundToAnotherCertificateIsUnauthorized` | `service-consumer` | bound to `service-unknown`'s certificate | `401`, `does not match the cnf claim` |
| `protectedResourceMetadataAdvertisesCertificateBoundTokens` | `service-consumer` | none | RFC 9728 document: `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`, `tls_client_certificate_bound_access_tokens: true` |
| `healthNeedsNeitherTokenNorAllowListedCn` | `service-unknown` | none | `200` |
| `handshakeFailsWithoutClientCertificate` | none | — | [`ResourceAccessException`][ResourceAccessException] on a URL that answers `200` with a certificate |

</details>

`ClientCertificateFilterTest` needs no Docker. It checks which paths skip the CN check: only
`/actuator/health` and the paths below it, judged by the normalized path, so
`/actuator/health/../../api/v1/…` doesn't.

<a id="project-layout"></a>
## <span style="color:hsl(260,60%,65%)">11. 📁 <a name="h-11-project-layout"><img src="images/icons/heading/README/11-project-layout.svg" height="36" align="middle" alt="Project layout"></a></span>

```
service-producer
├── pom.xml                                   parent: learning-mtls → super-pom
└── src
    ├── main
    │   ├── java/com/org/mtls/producer
    │   │   ├── ProducerApplication.java
    │   │   ├── config
    │   │   │   ├── MtlsProperties.java           mtls.allowed-client-cns, mtls.require-certificate-bound-tokens
    │   │   │   └── SecurityConfig.java           OAuth 2.0 resource server: KidJwtDecoder + RFC 8705 binding, RFC 9728 metadata
    │   │   ├── controller
    │   │   │   └── GreetingController.java       GET /api/v1/greetings/{name}
    │   │   ├── dto
    │   │   │   └── Greeting.java                 response record (callerCn, callerClientId)
    │   │   ├── entites
    │   │   │   └── GreetingTemplate.java         record entity
    │   │   ├── filter
    │   │   │   └── ClientCertificateFilter.java  CN allow-list
    │   │   └── repository
    │   │       └── GreetingTemplateRepository.java
    │   └── resources
    │       ├── application.yml
    │       ├── banner.txt
    │       ├── db/migration/V1__…, V2__…
    │       └── ssl/generate-certs.sh, service-producer-keystore.p12, truststore.p12
    └── test
        ├── java/com/org/mtls/producer
        │   ├── MtlsIntegrationTest.java
        │   ├── TestcontainersConfiguration.java
        │   └── filter/ClientCertificateFilterTest.java
        └── resources/ssl/service-consumer-keystore.p12, service-unknown-keystore.p12
```

<a id="production-notes"></a>
## <span style="color:hsl(0,80%,60%)">12. ⚠️ <a name="h-12-production-notes"><img src="images/icons/heading/README/12-production-notes.svg" height="36" align="middle" alt="Production notes"></a></span>

- The `.p12` stores in `src/*/resources/ssl` are **demo material** committed so the project runs
  out of the box. Real deployments mount stores from a secret manager and set
  `SSL_KEYSTORE_LOCATION=file:/…`. The CA private key (`../certs/out/ca.key`) is never committed.
- Replace `changeit` and the demo Jasypt master key; inject both via env/secret store.
- Consider short-lived certs (cert-manager, Vault PKI, SPIFFE/SPIRE) and enabling
  `spring.ssl.bundle.jks.*.reload-on-update` with file-based stores for hot rotation.
- For richer authorization map the CN to roles with Spring Security's `x509()` support.
- Tokens are bound to the client certificate (RFC 8705, `cnf.x5t#S256`), so the service must see
  the client certificate itself. Behind a TLS-terminating gateway or mesh, have the proxy forward
  the verified certificate, and accept it only from the proxy. Fetch the JWKS over HTTPS.

<a id="qa"></a>
## <span style="color:hsl(190,80%,50%)">13. ❓ <a name="h-13-q-a"><img src="images/icons/heading/README/13-q-a.svg" height="36" align="middle" alt="Q&amp;A"></a></span>

<a id="qa-keystore-from-crt"></a>
### <span style="color:hsl(20,80%,58%)">13.1 How do I create a keystore and a truststore from a CA-issued `.crt` file?</span>

**Q:** How can you create a keystore and a truststore from an X.509 `.crt` file issued by a CA?

**A:** The truststore needs only the CA certificate. The keystore also needs the **private key**, and a
`.crt` doesn't contain one: it is wherever the CSR was made. For this module:

<img src="images/tables/README/how-do-i-create-a-keystore-and-a-truststore-from-a.webp" width="700" alt="Table: How do I create a keystore and a truststore from a CA-issued .crt file? (service-producer.key: private key from the CSR step, service-producer.crt: certificate issued by the CA, ca.crt: CA certificate, plus …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How do I create a keystore and a truststore from a CA-issued .crt file? -->
| File | `service-producer-keystore.p12` | `truststore.p12` |
|---|---|---|
| `service-producer.key`: private key from the CSR step | ✅ | ❌ |
| `service-producer.crt`: certificate issued by the CA | ✅ | ❌ |
| `ca.crt`: CA certificate, plus any intermediates | ✅ as the chain | ✅ |

</details>

The commands are the same as for the consumer, with `service-producer` in place of `service-consumer`. The
[consumer README, 12.1](../service-consumer/README.md#qa-keystore-from-crt) has them for openssl and
keytool, together with the checks and the usual traps.

One thing differs here. The producer's truststore must hold the CA that signed its **callers'**
certificates, not `service-producer.crt`. Trusting a CA accepts every certificate that CA issues, which
is why the CN allow-list ([4.2](#layers-of-checks)) is still needed.

<a id="qa-ca-private-key"></a>
### <span style="color:hsl(80,80%,50%)">13.2 Does the CA email me the private key?</span>

**Q:** Does the CA mail you the private key?

**A:** No. In the normal flow the CA never has the private key, so it has nothing to send. You generate
the key pair and send a **CSR** (certificate signing request): your public key and subject, signed
with your private key to prove you hold it. The CA checks who you are, signs the public key and sends
back only the certificate.

The [root README, 7.2](../README.md#csr-flow) draws the exchange. The part you run:

```bash
# -addext requests the SAN: the consumer checks the host it dialled against the SAN
openssl req -new -newkey rsa:2048 -nodes -sha256 \
  -keyout service-producer.key -out service-producer.csr \
  -subj "/CN=service-producer/O=com.org" \
  -addext "subjectAltName=DNS:service-producer,DNS:localhost,IP:127.0.0.1"
# send service-producer.csr to the CA and keep service-producer.key private
```

`generate-certs.sh` plays both roles on one machine. It creates the key and CSR, then signs the CSR
with the demo CA's `ca.key`, which stays in the git-ignored `certs/out` at the repo root. No private
key ever travels.

**Exception: the CA generates the key for you.** Some CAs, enterprise PKI portals (for example
Microsoft AD CS web enrollment or Venafi) and cloud consoles can create the key pair on their side.
You then download a password-protected `.pfx`/`.p12` holding key, certificate and chain. That file
already is a keystore: point `SSL_KEYSTORE_LOCATION` at it and set `key.alias` to its entry (see
`keytool -list`), or convert it:

```bash
keytool -importkeystore -srckeystore download.pfx -srcstoretype PKCS12 \
  -destkeystore service-producer-keystore.p12 -deststoretype PKCS12
```

> ⚠️ Whoever generated the key has seen it. Treat a private key sent **by email** as compromised:
> mail servers and inboxes keep copies. Prefer the CSR flow. If server-side generation is
> unavoidable, download over HTTPS and protect the file with a strong password.

**So where is my key?** Wherever the CSR was made:

- **openssl:** the `.key` file next to the `.csr`.
- **keytool:** inside the `.jks`/`.p12` used with `keytool -certreq`.
- **IIS / Windows:** in the Windows certificate store. Complete the certificate request, then export
  a `.pfx`.
- **A teammate or ops made the CSR:** ask them.

Not found anywhere? Then it is lost. Create a new key and CSR and ask the CA to reissue the
certificate (rekey); most CAs do that free of charge while the certificate is still valid.

<a id="qa-keystore-by-role"></a>
### <span style="color:hsl(300,70%,60%)">13.3 Does a service need a keystore if it only calls another service, or only serves one?</span>

**Q:** Does a service need a keystore if it only consumes an external service but doesn't expose
any REST API, or the other way round?

**A:** It depends on which side has to prove its identity, not on which way the calls go. A service needs
a **keystore** when *it* must show a certificate, and a **truststore** when it must check *the other
side's*.

The producer is the "only serves an API" case. It calls no service with its own certificate; it only
downloads Keycloak's public keys and talks to PostgreSQL.

- It needs `service-producer-keystore.p12` because it serves HTTPS on `:8443`.
- It needs `truststore.p12` only because it runs `client-auth: need` and must check the callers'
  certificates. With one-way HTTPS the truststore could go.
- The consumer is the mirror case. It needs a keystore even for its outgoing calls, because the producer
  asks for a client certificate.

The [consumer README, 12.6](../service-consumer/README.md#qa-keystore-by-role) has the table for every
combination of role and TLS mode, and what a Spring Boot bundle does with only one store.

<a id="qa-https-without-keystore"></a>
### <span style="color:hsl(30,80%,55%)">13.4 How can a service make HTTPS calls without a keystore, and why does mTLS need one?</span>

**Q:** Why doesn't a service need a keystore if it has to make HTTPS calls? How can it build an
[`SSLContext`][SSLContext] for an HTTPS call without one? And what changes with mTLS?

**A:** In ordinary (one-way) TLS only the **server** proves who it is, so only the server needs a private
key. The client needs trusted CA certificates to check the server, and session keys, which every
handshake creates fresh in memory. Neither comes from a keystore, so `SSLContext.init(null, trustManagers,
null)` is enough.

In mTLS the server also sends a `CertificateRequest`, and the client must answer with a certificate *and* a
signature made with its private key. That takes a keystore. Called with and without one, this producer
answers:

<img src="images/tables/README/how-can-a-service-make-https-calls-without-a-keyst.webp" width="700" alt="Table: How can a service make HTTPS calls without a keystore, and why does mTLS need one? (init(null, trust, null), init(kmf.getKeyManagers(), trust, null))">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How can a service make HTTPS calls without a keystore, and why does mTLS need one? -->
| Client's `ctx.init(...)` | Result |
|---|---|
| `init(null, trust, null)` | `SSLHandshakeException: (certificate_required) Received fatal alert: certificate_required` |
| `init(kmf.getKeyManagers(), trust, null)` | `200` with `callerCn: service-consumer` |

</details>

The client-side code and the Spring Boot configuration are in the
[consumer README, 12.7](../service-consumer/README.md#qa-https-without-keystore).

<a id="qa-shared-truststore"></a>
### <span style="color:hsl(120,60%,45%)">13.5 Do two services calling each other over mTLS need to swap truststores, or can they share one?</span>

**Q:** Do we have to exchange truststores when both microservices make HTTPS calls to each other with
mTLS? Can one truststore holding both services' certificate chains and hostnames be kept and used by
both?

**A:** They can share one, and nothing has to be exchanged, as long as both certificates are issued by the
same CA. A truststore holds the CA that signed the *other* side's certificate. With a common CA that is
the same certificate for both services, and this repo already works that way: both `truststore.p12` files
hold exactly one entry, `mtls-demo-ca`.

The services' own certificates and hostnames don't go into the truststore, and private keys never do. The
[consumer README, 12.8](../service-consumer/README.md#qa-shared-truststore) explains why, and covers two
different CAs, rotation and the configuration for one shared file.

<a id="qa-private-key"></a>
### <span style="color:hsl(250,75%,65%)">13.6 What is a private key, how do you create one, and what's inside it?</span>

**Q:** What is a private key, how do you create one, and what does it actually contain?

**A:**

**What a private key is.** A private key is the secret half of an asymmetric (public/private) key
pair; every key pair in this project is RSA. The public half ends up inside the `.crt` the CA
signs and can be shared with anyone. The private half must never leave the host that generated it
([13.2](#qa-ca-private-key)) — whoever holds it can do two things the public key alone cannot:

- **Sign** — produce a signature over data that anyone with the public key can verify came from the
  key holder. TLS uses this in `CertificateVerify` during the handshake
  ([13.9](#qa-handshake-signing)).
- **Decrypt** — recover plaintext encrypted with the matching public key. TLS 1.3 ([Stack](#stack))
  doesn't use this for the session itself — session keys come from ephemeral X25519/ECDHE instead
  ([13.4](#qa-https-without-keystore)) — so here the private key's only job in the handshake is
  signing.

Mathematically it isn't one secret number; it's a small set of numbers derived from two large
random primes, listed in the last part below. (EC/Ed25519 private keys look different — a single
random scalar — but this project uses RSA throughout, so that's not covered here.)

**How you create one.** `generate-certs.sh` ([4.1](#how-mutual-tls-is-enforced)) creates every leaf
key the same way, as a side effect of building the CSR:

```bash
openssl req -newkey rsa:2048 -nodes -sha256 \
  -keyout service-producer.key -out service-producer.csr \
  -subj "/CN=service-producer/O=com.org"
```

`-newkey rsa:2048` does the actual key generation before the CSR is built:

1. Generate two large random primes, **p** and **q** (~1024 bits each, so their product is 2048 bits).
2. Compute the modulus **n = p × q** and **φ(n) = (p−1)(q−1)**.
3. Pick the public exponent **e** — almost always `65537` (`0x10001`): prime, cheap to verify with,
   large enough to avoid low-exponent attacks.
4. Compute the private exponent **d = e⁻¹ mod φ(n)** (modular inverse).
5. Store `p`, `q` and the CRT (Chinese Remainder Theorem) helper values alongside `d`, so signing
   with the key runs roughly 4× faster than a naive computation using `d` alone.

`-nodes` ("no DES") writes `service-producer.key` **unencrypted** — anyone who can read the file
has the key. That's fine here because the script immediately folds it into a password-protected
`.p12` ([4.1](#how-mutual-tls-is-enforced)) and the loose copy stays in `certs/out` on your machine; a
standalone `.key` you intend to keep around should instead be generated with a passphrase
(`-aes256`) or protected by filesystem/KMS permissions. It also never gets the chance to be
committed by accident — `*.key` and `certs/out/` are both in `.gitignore`.

Same generation, spelled out as its own command (what `-newkey` does internally):

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out service-producer.key
```

Or with `keytool`, which generates the key **and** stores it directly inside a keystore entry,
self-signed until a CA-issued certificate replaces it ([13.1](#qa-keystore-from-crt)):

```bash
keytool -genkeypair -alias service-producer -keyalg RSA -keysize 2048 \
  -keystore service-producer-keystore.p12 -storetype PKCS12
```

**What we have in a private key.** An RSA private key is a small ASN.1 structure, not just "a
number" — `openssl rsa -in service-producer.key -text -noout` prints every field:

<img src="images/tables/README/what-is-a-private-key-how-do-you-create-one-and-wh.webp" width="700" alt="Table: What is a private key, how do you create one, and what's inside it? (modulus (n), publicExponent (e), privateExponent (d), prime1, prime2 (p, q), exponent1, exponent2, coefficient)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What is a private key, how do you create one, and what's inside it? -->
| Field | What it is | Secret? |
|---|---|---|
| `modulus` (n) | p × q — also published inside the certificate as the public key's modulus | No (public) |
| `publicExponent` (e) | Almost always `65537` | No (public) |
| `privateExponent` (d) | e⁻¹ mod φ(n) — the number that makes the key "private"; this plus `n` is enough to decrypt/sign | **Yes** |
| `prime1`, `prime2` (p, q) | The two random primes whose product is n | **Yes** — leaking either lets an attacker factor n instantly and rederive d |
| `exponent1`, `exponent2` | d mod (p−1), d mod (q−1) — CRT shortcuts | **Yes** |
| `coefficient` | q⁻¹ mod p — the third CRT shortcut | **Yes** |

</details>

```
Private-Key: (2048 bit, 2 primes)
modulus:
    00:ac:7d:40:ea:f7:a9:fc:51:a2:b1:ff:f3:02:e7:
    ... (2048 bits ≈ 256 bytes, printed as hex)
publicExponent: 65537 (0x10001)
privateExponent:
    4a:ea:5b:b7:b1:b9:72:8d:42:4c:6d:0d:ee:c4:d7:
    ...
prime1: ...
prime2: ...
exponent1: ...
exponent2: ...
coefficient: ...
```

(Run against a throwaway key, OpenSSL 3.6.3 — the bytes are irrelevant, only the field names matter.)

On disk, that structure is DER-encoded (binary ASN.1), then Base64-wrapped between markers — that's
what a `.key` file is:

```
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCsfUDq96n8UaKx
...
-----END PRIVATE KEY-----
```

Three headers show up in the wild, and it matters which one a tool expects:

<img src="images/tables/README/three-headers-show-up-in-the-wild-and-it-matters-w.webp" width="700" alt="Table: Three headers show up in the wild, and it matters which one a tool expects (-----BEGIN PRIVATE KEY-----, -----BEGIN RSA PRIVATE KEY-----, -----BEGIN ENCRYPTED PRIVATE KEY-----)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Three headers show up in the wild, and it matters which one a tool expects -->
| Header | Format | Notes |
|---|---|---|
| `-----BEGIN PRIVATE KEY-----` | PKCS#8 | Algorithm-agnostic wrapper (RSA, EC, Ed25519 all use it). What `openssl req -newkey` and `genpkey` produce by default on OpenSSL 3.x — confirmed against this repo's exact command above, so this is what `generate-certs.sh` actually writes |
| `-----BEGIN RSA PRIVATE KEY-----` | PKCS#1 | RSA-only, older format. OpenSSL 1.1's `genrsa` wrote it; OpenSSL 3 writes it only with `-traditional`. Still seen in older tooling and exports |
| `-----BEGIN ENCRYPTED PRIVATE KEY-----` | PKCS#8, encrypted | The key content is itself encrypted with a passphrase (`-aes256` at generation) |

</details>

Converting between them re-wraps the same key, it doesn't create a new one:
`openssl rsa -in key.pem -traditional -out key-pkcs1.pem` → PKCS#1,
`openssl pkey -in key-pkcs1.pem -out key-pkcs8.pem` → PKCS#8. On OpenSSL 3, `openssl rsa` without
`-traditional` writes PKCS#8.

Once `service-producer.key` is folded into `service-producer-keystore.p12`
([4.1](#how-mutual-tls-is-enforced)), this same field structure sits inside the PKCS#12 file's
`PrivateKeyEntry` — just encrypted at rest with the store password instead of living in a plaintext
`.key` file. `keytool -list -v` names the entry and shows the certificate; it never prints the
private fields above.

<a id="qa-venafi"></a>
### <span style="color:hsl(340,75%,58%)">13.7 What is Venafi used for, and does it create the certificate, private key and public key?</span>

**Q:** My company uses Venafi. What is it used for, and does it create the digital certificate, the
private key and the public key?

**A:**

**What Venafi is for.** Venafi (Machine Identity Management / Certificate Lifecycle Management —
part of CyberArk since 2024) is the enterprise layer that sits **in front of** the CAs and automates
everything `generate-certs.sh` does by hand here, across every certificate the company owns instead
of three demo ones:

<img src="images/tables/README/what-is-venafi-used-for-and-does-it-create-the-cer.webp" width="700" alt="Table: What is Venafi used for, and does it create the certificate, private key and public key? (Discovery — scans the network, cloud accounts and Kubernetes clusters for every certificate in use, including ones …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What is Venafi used for, and does it create the certificate, private key and public key? -->
| Function | What it replaces in this repo |
|---|---|
| **Discovery** — scans the network, cloud accounts and Kubernetes clusters for every certificate in use, including ones nobody is tracking | Knowing `service-producer-keystore.p12` exists and expires in 825 days ([4.1](#how-mutual-tls-is-enforced)) |
| **Enrollment** — builds/collects a CSR and submits it to whichever CA policy points at: a public CA (DigiCert, Sectigo, Entrust…), an internal CA (Microsoft ADCS, EJBCA), or a Venafi-hosted subordinate CA | Running `openssl req -newkey rsa:2048 …` and signing it with `ca.key` ([13.2](#qa-ca-private-key)) |
| **Policy enforcement** — blocks requests using weak key sizes/algorithms, wrong SANs, disallowed CAs, or too-long validity | Nothing enforces this here — the script just uses whatever's hardcoded |
| **Renewal & installation** — renews before expiry and pushes the new cert into the target keystore/load balancer/server config, often restarting the service | Re-running `generate-certs.sh` and restarting the app by hand |
| **Revocation & inventory reporting** | Not needed at demo scale |

</details>

Products: **Trust Protection Platform (TPP)**, self-hosted, and **Venafi Control Plane / Venafi as a
Service (VaaS)**, SaaS. A separate product, **CodeSign Protect**, does the same job for code-signing
keys/certificates rather than TLS ones.

**Does Venafi create the digital certificate?** No — Venafi is, in the overwhelming majority of
deployments, not itself a CA. It automates the exact CSR → CA → certificate flow from
[13.2](#qa-ca-private-key), fanned out across every CA the company uses instead of one demo
`ca.key`. The CA — public or internal — still does the actual signing; Venafi's job is getting the
right CSR to the right CA under the right policy, and making sure what comes back is installed and
renewed everywhere it's needed.

**Does Venafi create the private and public key?** Depends on the enrollment mode — the same two
options already described generically in [13.2](#qa-ca-private-key):

<img src="images/tables/README/mode-who-generates-the-key-pair-where-the-private.webp" width="700" alt="Table: Mode, Who generates the key pair, Where the private key ends up (Local generation (default for most integrations — an installed Venafi agent, or the requesting software/appliance itself), Central generation …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

| Mode | Who generates the key pair | Where the private key ends up |
|---|---|---|
| **Local generation** (default for most integrations — an installed Venafi agent, or the requesting software/appliance itself) | The endpoint | Never leaves it — only the CSR (public key + subject, [13.6](#qa-private-key)) goes to Venafi and onward to the CA, same as `service-producer.key` in this repo |
| **Central generation** (for devices that can't build their own CSR — older load balancers, network appliances) | Venafi Platform itself | Generated centrally, delivered to the endpoint (often a password-protected PKCS#12/PFX), and optionally escrowed in Venafi's encrypted vault for recovery |

</details>

Local generation is the safer default, for the same reason [13.2](#qa-ca-private-key) flags CA-side
key generation as needing care: whoever generates the key has, for at least a moment, seen it. Once
a certificate and key exist, Venafi's integrations can also do the packaging step this repo does by
hand with `openssl pkcs12 -export` ([13.1](#qa-keystore-from-crt)) — installing straight into a Java
keystore, IIS, F5, NetScaler, etc.

For Kubernetes-native issuance, Venafi ships a [cert-manager](https://cert-manager.io/) issuer, so a
cluster workload gets the same enroll/renew/install automation through a `Certificate` custom
resource instead of a shell script — one more option alongside cert-manager, Vault PKI and
SPIFFE/SPIRE already mentioned in [Production notes](#production-notes).

<a id="qa-csr"></a>
### <span style="color:hsl(160,70%,40%)">13.8 What is a CSR, in detail?</span>

**Q:** What exactly is a CSR (Certificate Signing Request) — what's inside it, and how does a CA
use it?

**A:** A CSR is the middle step between the key pair ([13.6](#qa-private-key)) and the signed
certificate: a small message that says *"here is my public key and identity, and I can prove I hold
the matching private key."* It's defined by **PKCS#10**, and every `.csr` file `generate-certs.sh`
creates is one.

**What's inside it.** Like the private key ([13.6](#qa-private-key)), it's an ASN.1 structure,
visible with `openssl req -in service-producer.csr -text -noout`:

<img src="images/tables/README/what-is-a-csr-in-detail.webp" width="700" alt="Table: What is a CSR, in detail? (CertificationRequestInfo, signatureAlgorithm, signature)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What is a CSR, in detail? -->
| Part | Contents | Signed? |
|---|---|---|
| `CertificationRequestInfo` | Version, **Subject** (`CN=service-producer, O=com.org`), **Subject Public Key Info** (the public key: modulus + `65537`, [13.6](#qa-private-key)), and **Attributes** — extensions the requester would like in the final cert, typically `subjectAltName` | This is what gets signed |
| `signatureAlgorithm` | e.g. `sha256WithRSAEncryption` | — |
| `signature` | A signature **over the `CertificationRequestInfo` bytes, made with the private key** | The proof |

</details>

That signature is the entire point. The CA (or, here, the script standing in for one) recomputes the
hash of `CertificationRequestInfo` and checks it against the enclosed public key. If it matches,
whoever submitted the CSR must hold the private key paired with that public key — without the
private key ever being sent. `openssl req -verify` performs exactly this check:

```bash
$ openssl req -in service-producer.csr -verify -noout
Certificate request self-signature verify OK
```

("Self-signature" here means the CSR is signed with its *own* subject's key — not to be confused
with a self-signed *certificate*, where issuer = subject.)

**What this repo's own CSR looks like.** `generate-certs.sh`'s leaf command has no `-addext`:

```bash
openssl req -newkey rsa:2048 -nodes -sha256 \
  -keyout "${name}.key" -out "${name}.csr" \
  -subj "/CN=${name}/O=com.org"
```

so its `Attributes` come back empty:

```
Certificate Request:
    Data:
        Version: 1 (0x0)
        Subject: CN=service-producer, O=com.org
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Modulus:
                    00:b2:99:15:d0:fe:95:a9:69:57:a5:70:2d:f0:13:
                    ... (2048 bits, same shape as the private key's modulus, 13.6)
                Exponent: 65537 (0x10001)
        Attributes:
            (none)
            Requested Extensions:
    Signature Algorithm: sha256WithRSAEncryption
    Signature Value:
        8d:c7:3d:57:f1:08:89:83:d3:6d:38:f9:48:17:46:a2:59:fa:
        ...
```

(Run against a throwaway CSR, OpenSSL 3.6.3 — only the shape matters, not the bytes.)

That's fine here because the script re-signs the CSR itself right after
(`openssl x509 -req … -extfile "${name}.ext"`, [4.1](#how-mutual-tls-is-enforced)), supplying the
SAN/`keyUsage`/`extendedKeyUsage` separately from that `.ext` file — `openssl x509 -req` doesn't
carry a CSR's own requested extensions into the certificate unless told to. A CSR headed to a
**real** CA should request the SAN itself, since the CA decides whether to honour it. That's why
[13.2](#qa-ca-private-key)'s example adds it explicitly:

```bash
openssl req -new -newkey rsa:2048 -nodes -sha256 \
  -keyout service-producer.key -out service-producer.csr \
  -subj "/CN=service-producer/O=com.org" \
  -addext "subjectAltName=DNS:service-producer,DNS:localhost,IP:127.0.0.1"
```

which fills the same `Attributes` section in instead of leaving it empty:

```
        Attributes:
            Requested Extensions:
                X509v3 Subject Alternative Name:
                    DNS:service-producer, DNS:localhost, IP Address:127.0.0.1
```

Browsers reject a server certificate that has no SAN (the JDK still falls back to the CN), so a CSR
sent to a real CA should always request one — even though the CA may still override it with its
own policy.

**On the wire / on disk**, a CSR is Base64(DER) between markers, the same shape as the private key
([13.6](#qa-private-key)) but with its own header:

```
-----BEGIN CERTIFICATE REQUEST-----
MIICsTCCAZkCAQAwLTEZMBcGA1UEAwwQc2VydmljZS1wcm9kdWNlcjEQMA4GA1UE
...
-----END CERTIFICATE REQUEST-----
```

**What the CA actually does with it** (`generate-certs.sh` plays the CA role for its leaf certs):

1. Verify the signature against the enclosed public key — proof of possession, above.
2. Verify identity: domain control validation for a public CA, an internal identity check for a
   private CA or a Venafi-mediated request ([13.7](#qa-venafi)), or — here — nothing at all, since
   the script trusts whatever `-subj` it was given.
3. Apply its **own** policy for what the issued certificate actually gets (SAN, validity period, key
   usage) — a requested extension in the CSR is a request, not a guarantee.
4. Sign a new structure, the certificate: the CSR's subject and public key, plus the CA's chosen
   extensions and validity, signed with the **CA's** private key. That's `service-producer.crt`.

The CSR itself is then disposable — `generate-certs.sh` deletes it (`rm -f "${name}.csr" …`) right
after signing, since nothing past this point needs it again. Losing it costs nothing, unlike losing
the private key ([13.2](#qa-ca-private-key)): a new CSR is one `openssl req` away, from the same key.

<a id="qa-handshake-signing"></a>
### <span style="color:hsl(200,80%,55%)">13.9 What is signing during the TLS handshake, and why does it need a private key?</span>

**Q:** What is signing during the TLS handshake, and why does it need a private key?

**A:** Signing is how each side proves, *during this very handshake*, that it owns the certificate it
just sent. A certificate is public, so presenting one proves nothing. A fresh signature over the
handshake proves it, because only the holder of the matching private key can make one, and anyone can
check it with the public key in the certificate.

The producer signs with the key from `service-producer-keystore.p12` in every full handshake. Because it
runs `client-auth: need`, it also demands such a signature from the caller. A caller with a copied
`service-consumer.crt` but without the key fails there.

What exactly is signed, why that stops replay and a man in the middle, and an `openssl` experiment are in
the [consumer README, 12.9](../service-consumer/README.md#qa-handshake-signing). More on the private key
itself: [13.6](#qa-private-key).

<!-- Library classes mentioned above, linked to their source at the versions this project builds with. -->

[ConfigurationProperties]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/core/spring-boot/src/main/java/org/springframework/boot/context/properties/ConfigurationProperties.java
[DataSourceProperties]: https://github.com/spring-projects/spring-boot/blob/v4.1.2/module/spring-boot-jdbc/src/main/java/org/springframework/boot/jdbc/autoconfigure/DataSourceProperties.java
[DecryptionException]: https://github.com/ulisesbocchio/jasypt-spring-boot/blob/jasypt-spring-boot-parent-4.0.4/jasypt-spring-boot/src/main/java/com/ulisesbocchio/jasyptspringboot/exception/DecryptionException.java
[EnableEncryptablePropertiesBeanFactoryPostProcessor]: https://github.com/ulisesbocchio/jasypt-spring-boot/blob/jasypt-spring-boot-parent-4.0.4/jasypt-spring-boot/src/main/java/com/ulisesbocchio/jasyptspringboot/configuration/EnableEncryptablePropertiesBeanFactoryPostProcessor.java
[EncryptablePropertyDetector]: https://github.com/ulisesbocchio/jasypt-spring-boot/blob/jasypt-spring-boot-parent-4.0.4/jasypt-spring-boot/src/main/java/com/ulisesbocchio/jasyptspringboot/EncryptablePropertyDetector.java
[EncryptablePropertyResolver]: https://github.com/ulisesbocchio/jasypt-spring-boot/blob/jasypt-spring-boot-parent-4.0.4/jasypt-spring-boot/src/main/java/com/ulisesbocchio/jasyptspringboot/EncryptablePropertyResolver.java
[Environment]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-core/src/main/java/org/springframework/core/env/Environment.java
[LdapName]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.naming/share/classes/javax/naming/ldap/LdapName.java
[PropertySource]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-core/src/main/java/org/springframework/core/env/PropertySource.java
[RandomIvGenerator]: https://github.com/jasypt/jasypt/blob/jasypt-1.9.3/jasypt/src/main/java/org/jasypt/iv/RandomIvGenerator.java
[RequiredArgsConstructor]: https://github.com/projectlombok/lombok/blob/v1.18.48/src/core/lombok/RequiredArgsConstructor.java
[ResourceAccessException]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-web/src/main/java/org/springframework/web/client/ResourceAccessException.java
[Slf4j]: https://github.com/projectlombok/lombok/blob/v1.18.48/src/core/lombok/extern/slf4j/Slf4j.java
[SSLContext]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLContext.java
[SSLHandshakeException]: https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/javax/net/ssl/SSLHandshakeException.java
[StringEncryptor]: https://github.com/jasypt/jasypt/blob/jasypt-1.9.3/jasypt/src/main/java/org/jasypt/encryption/StringEncryptor.java
[Value]: https://github.com/spring-projects/spring-framework/blob/v7.0.10/spring-beans/src/main/java/org/springframework/beans/factory/annotation/Value.java
