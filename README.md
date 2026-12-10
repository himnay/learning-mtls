# <span style="color:hsl(55,80%,50%)">learning-mtls — Mutual TLS + OAuth 2.0 between Spring Boot services</span>

<a id="table-of-contents"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-table-of-contents"><img src="images/icons/heading/README/00-table-of-contents.svg" height="36" align="middle" alt="Table of contents"></a></span>

1. 🎯 [Overview](#overview)
    - 1.1 [mTLS in one picture — CA, keys, keystores, truststores and the two APIs](#mtls-in-one-picture)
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
    - 13.2 [Decrypt a value locally](#jasypt-decrypt-locally)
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

```mermaid
flowchart LR
    curl -- "HTTPS (one-way TLS)<br/>Bearer token · hello.read" --> C["service-consumer<br/>:9443"]
    C -- "mTLS · TLS 1.3<br/>client cert CN=service-consumer<br/>Bearer token · greetings.read" --> P["service-producer<br/>:8443 · client-auth=need"]
    P -- "JDBC · password = ENC(...)" --> DB[("PostgreSQL 19<br/>:5434")]
    curl -. "client_credentials" .-> K["Keycloak 26.8 · realm mtls-demo<br/>:8180 HTTP · :8543 HTTPS + client cert"]
    C -. "client_credentials over mTLS (:8543)<br/>token bound to its cert<br/>+ JWKS by kid" .-> K
    P -. "JWKS by kid" .-> K
```

<a id="mtls-in-one-picture"></a>
### <span style="color:hsl(200,80%,55%)">1.1 mTLS in one picture — CA, keys, keystores, truststores and the two APIs</span>

One diagram from the CA issuing certificates to a greeting coming back through both APIs. It shows
what each file holds, when it is read, and which store answers which question during the handshake.
Sections [7.2](#csr-flow) (CSR), [7.4](#path-validation) (path validation),
[8.1](#keystore-vs-truststore) (stores) and [10.5](#the-mtls-handshake) (wire-level handshake) zoom
into the individual steps.

```mermaid
sequenceDiagram
    autonumber
    participant CA as mTLS Demo Root CA<br/>ca.key 🔐 · ca.crt
    participant U as curl / Insomnia<br/>trusts ca.crt
    box rgba(80,160,255,0.12) service-consumer
        participant CKS as consumer keystore.p12<br/>PrivateKeyEntry
        participant CTS as consumer truststore.p12<br/>trustedCertEntry
        participant C as service-consumer<br/>:9443 · Feign → JDK HttpClient
    end
    box rgba(255,140,80,0.12) service-producer
        participant P as service-producer<br/>:8443 · Tomcat · client-auth=need
        participant PTS as producer truststore.p12<br/>trustedCertEntry
        participant PKS as producer keystore.p12<br/>PrivateKeyEntry
    end

    rect rgba(160,160,160,0.10)
    Note over CA,PKS: ① BUILD TIME — generate-certs.sh issues both identities from one CA
    CA->>CA: openssl req -x509 rsa:4096 → ca.key (private, stays in certs/out) + ca.crt (self-signed, public)
    C->>C: generate an RSA-2048 key pair — the private key never leaves this service
    C->>CA: CSR: CN=service-consumer, SAN localhost + 127.0.0.1, public key, signed with its own private key
    CA->>CA: check the CSR signature, then sign the certificate with ca.key<br/>EKU serverAuth + clientAuth, valid 825 days
    CA-->>C: service-consumer.crt = identity + public key + CA signature
    C->>CKS: pkcs12 -export: private key + chain [service-consumer.crt, ca.crt]<br/>alias service-consumer, password changeit
    CA->>CTS: keytool -importcert ca.crt, alias mtls-demo-ca (certificate only, no key)
    Note over P,PKS: same steps for service-producer: own key pair → CSR → certificate signed by the same CA
    P->>PKS: private key + chain [service-producer.crt, ca.crt], alias service-producer
    CA->>PTS: ca.crt, alias mtls-demo-ca
    CA->>U: ca.crt (insomnia-certs/ca.crt, curl --cacert)
    end

    rect rgba(120,200,120,0.10)
    Note over CA,PKS: ② STARTUP — Spring Boot SSL bundles become JSSE managers
    C->>CKS: open with the password → KeyManager (private key + chain)
    C->>CTS: open → TrustManager (trust anchor = the CA's public key)
    P->>PKS: open → KeyManager
    P->>PTS: open → TrustManager. client-auth=need: every caller must send a certificate
    end

    rect rgba(80,160,255,0.08)
    Note over U,C: ③ CONSUMER API — one-way TLS on :9443
    U->>C: ClientHello
    CKS-->>C: KeyManager → alias service-consumer (the same identity serves :9443)
    C->>U: Certificate [service-consumer, CA] + CertificateVerify (signed with the consumer private key)
    U->>U: chain ends at ca.crt ✓ · SAN localhost ✓ · signature ✓ (no client certificate: :9443 does not ask)
    U->>C: 🔒 GET /api/v1/hello/himansu?lang=fr · Authorization: Bearer (scope hello.read)
    Note over C: token checked (section 20), then the consumer calls the producer
    end

    rect rgba(255,140,80,0.08)
    Note over C,PKS: ④ mTLS HANDSHAKE — consumer → producer on :8443
    C->>P: ClientHello + key share
    P->>C: ServerHello + key share → shared secret, everything after this is encrypted
    PTS-->>P: acceptable CA names = CN=mTLS Demo Root CA
    P->>C: CertificateRequest (send a certificate from one of these CAs)
    PKS-->>P: KeyManager → alias service-producer
    P->>C: Certificate [service-producer, CA]
    P->>C: CertificateVerify: handshake transcript signed with the producer private key
    C->>CTS: TrustManager: does the chain lead to mtls-demo-ca?<br/>CA signature on the leaf · dates · EKU serverAuth · SAN = localhost
    CTS-->>C: ✓ trusted
    Note over C: CertificateVerify checked with the public key inside the producer certificate<br/>→ the peer really holds the producer private key
    C->>CKS: KeyManager: a certificate issued by an acceptable CA → alias service-consumer
    C->>P: Certificate [service-consumer, CA]
    C->>P: CertificateVerify: transcript signed with the consumer private key
    P->>PTS: TrustManager: does the chain lead to mtls-demo-ca?<br/>CA signature · dates · EKU clientAuth (no hostname check for clients)
    PTS-->>P: ✓ trusted
    Note over P: CertificateVerify ✓ → the peer really holds the consumer private key
    Note over C,P: Finished both ways (HMAC over the transcript) → application traffic keys
    end

    rect rgba(255,200,80,0.08)
    Note over U,PKS: ⑤ PRODUCER API — HTTP inside the mTLS connection
    C->>P: 🔒 GET /api/v1/greetings/himansu?lang=fr · Authorization: Bearer (scope greetings.read)
    Note over P: ClientCertificateFilter: CN of the verified leaf = service-consumer, allow-listed ✓<br/>then the token check, then PostgreSQL
    P-->>C: 🔒 200 {"message":"Bonjour, himansu !", "callerCn":"service-consumer", "callerClientId":"service-consumer"}
    C-->>U: 🔒 200 {"consumer":"service-consumer", "callerClientId":"insomnia-client", "upstream":{…}}
    end
```

**The steps in detail**

The numbers match the diagram: Mermaid's `autonumber` numbers each arrow, so the grey notes have
no number of their own.

*① Build time — [`generate-certs.sh`](#certificates) creates the identities (steps 1–10).* Runs
once, on a developer machine, never in a service.

1. **The CA is born.** `openssl req -x509 -newkey rsa:4096 -days 3650` makes an RSA-4096 key pair
   and a certificate that the CA signs itself (issuer = subject = `CN=mTLS Demo Root CA`).
   `ca.key` is the most sensitive file in the project: whoever has it can mint a certificate that
   both services accept. It stays in `certs/out` and is never copied into a service or committed.
   `ca.crt` is public: its public key is what everyone later uses to check the CA's signatures.
2. **The service makes its own key pair.** `openssl req -newkey rsa:2048` generates the
   `service-consumer` key pair. The private key is the service's real identity; it never goes to
   the CA or anywhere else, only into the service's own keystore (step 6).
3. **Certificate Signing Request (CSR).** The CSR holds the name the service wants
   (`CN=service-consumer, O=com.org`) and its **public** key, and is signed with the service's own
   private key. That signature proves the requester owns the key in the request. The SANs
   (`DNS:service-consumer, DNS:localhost, IP:127.0.0.1`) and EKUs come from an extension file
   the script hands to the CA in step 4 (more in [7.2](#csr-flow)).
4. **The CA checks and signs.** `openssl x509 -req` checks the CSR's signature, then builds the
   certificate: subject and public key from the CSR, issuer `CN=mTLS Demo Root CA`, valid 825 days,
   EKU `serverAuth, clientAuth` (it may act as a TLS server *and* a TLS client), SANs as above.
   The CA signs the whole thing with `ca.key`. Change one byte afterwards and the signature fails.
5. **The certificate comes back.** `service-consumer.crt` = identity + public key + CA signature.
   It contains nothing secret: it is sent in clear in every handshake.
6. **The keystore is packed.** `openssl pkcs12 -export -name service-consumer -inkey … -in … -certfile ca.crt`
   puts the private key and the chain `[service-consumer.crt, ca.crt]` (chain length 2) under one
   alias, a `PrivateKeyEntry`, encrypted with the store password (`changeit` by default,
   `STORE_PASSWORD` overrides it). The chain travels with the key so the service can send the
   whole chain in step 17 / 30.
7. **The truststore is packed.** `keytool -importcert -alias mtls-demo-ca -file ca.crt` puts *only*
   the CA certificate in, as a `trustedCertEntry`. No private key, no leaf certificate: trusting
   the CA means trusting every certificate it signs, so one entry is enough.
8. **Same for the producer.** It repeats steps 2–6 with its own key pair and `CN=service-producer`,
   and ends with its own `service-producer-keystore.p12`. Both leaves are signed by the **same**
   CA, which is why each side will accept the other.
9. **Producer truststore.** The same `ca.crt`, alias `mtls-demo-ca`. Both truststores are
   identical: `keytool -list` shows the same SHA-256 fingerprint.
10. **The CA certificate goes to the tools.** curl (`--cacert ca.crt`) and Insomnia
    (`insomnia-certs/ca.crt`) get the CA certificate so they can check the consumer's server
    certificate in step 18. Without it you'd need `curl -k`, which turns the check off.

*② Startup — the stores become JSSE managers (steps 11–14).* Spring Boot reads the
`spring.ssl.bundle` config ([section 12](#spring-ssl-wiring)) when each service starts.

11. **Consumer KeyManager.** The keystore is opened with its password (`KEYSTORE_PASSWORD`,
    default `changeit`) and becomes an `X509KeyManager`: the component that later answers
    "which key and chain do I present?" A wrong password stops the service here, not on the first call.
12. **Consumer TrustManager.** The truststore becomes an `X509TrustManager` whose only trust anchor
    is the CA's public key. It answers "do I believe this peer's chain?" — used in step 27.
13. **Producer KeyManager.** Same as 11, for the producer's key and chain.
14. **Producer TrustManager + `client-auth: need`.** Tomcat gets the TrustManager and the setting
    `server.ssl.client-auth: need`: a caller without a certificate the TrustManager accepts doesn't
    complete the handshake at all (no HTTP response, not even a 401).

*③ Consumer API — one-way TLS on `:9443` (steps 15–19).*

15. **ClientHello.** curl or Insomnia opens a TLS connection to `https://localhost:9443` and offers
    TLS versions, cipher suites and a key share.
16. **The consumer picks its server identity.** Its KeyManager returns alias `service-consumer`:
    the same key and certificate it later uses as a *client* towards the producer.
17. **Certificate + CertificateVerify.** The consumer sends `[service-consumer, CA]` and signs the
    handshake transcript with its private key. The signature covers this connection's random
    values, so it can't be replayed on another connection.
18. **The caller checks the server.** Chain → `ca.crt` (the CA's signature on the leaf is valid),
    dates valid, SAN contains `localhost` (the host in the URL), CertificateVerify signature valid.
    `:9443` sends **no** CertificateRequest: callers of the consumer prove themselves with an OAuth
    token instead of a certificate.
19. **The consumer API call.** Encrypted inside the TLS connection: `GET /api/v1/hello/himansu?lang=fr`
    with `Authorization: Bearer <token>` (scope `hello.read`, `aud` service-consumer). The consumer
    checks the token ([section 20](#oauth2)) and, to answer, calls the producer — steps 20–36.

*④ mTLS handshake — consumer → producer on `:8443` (steps 20–33).* Feign's JDK `HttpClient` uses
the consumer's SSL bundle. Wire-level details (key exchange, key schedule) are in
[10.5](#the-mtls-handshake) and [10.6](#key-schedule).

20. **ClientHello + key share.** The consumer offers TLS 1.3 / 1.2, suites and an ephemeral key share.
21. **ServerHello + key share.** The producer picks TLS 1.3 and a suite and sends its own key share.
    Both sides now compute the same shared secret, so everything from step 22 on is encrypted —
    including both certificates, which an observer never sees in TLS 1.3.
22. **The producer reads its truststore's CA names.** Because of `client-auth: need`, it must ask
    for a client certificate; the acceptable issuers are the subjects in its truststore:
    `CN=mTLS Demo Root CA`.
23. **CertificateRequest.** "Send a certificate issued by one of these CAs." This message is what
    makes the TLS *mutual*; on `:9443` (step 17) it never appears.
24. **The producer picks its server identity.** KeyManager → alias `service-producer`.
25. **Producer Certificate.** `[service-producer, CA]` — public data, proves nothing yet.
26. **Producer CertificateVerify.** A signature over the transcript (all handshake messages so far)
    with the producer's private key. Only the real producer can make it. The producer then sends its
    `Finished` (an HMAC over the transcript); the diagram folds that into the last note of ④.
27. **The consumer's TrustManager validates the producer's chain** ([7.4](#path-validation)):
    the leaf's signature checks out with the CA's public key from the truststore; now is within
    each certificate's validity; EKU includes `serverAuth`; and — hostname verification — the SAN
    contains `localhost`, the host in `clients.producer.base-url`. Any failure → handshake aborted,
    Feign throws, the consumer answers `502`.
28. **Trusted.** The chain ends at `mtls-demo-ca`, a trust anchor. The consumer then checks the
    CertificateVerify from step 26 with the public key *inside* the producer's certificate. Chain
    valid + signature valid = "this peer is service-producer and holds its private key". A stolen
    `service-producer.crt` alone fails here.
29. **The consumer picks its client identity.** Its KeyManager looks for a key whose chain is issued
    by one of the CAs from step 23 and finds alias `service-consumer`. If none matched, it would send
    an empty certificate and the producer would end the handshake.
30. **Consumer Certificate.** `[service-consumer, CA]`.
31. **Consumer CertificateVerify.** A transcript signature with the consumer's private key — the
    proof the producer asked for in step 23. Then the consumer's `Finished`.
32. **The producer's TrustManager validates the consumer's chain.** Same CA signature and date
    checks, EKU `clientAuth`. There is **no hostname check** for clients — a client has no URL to
    match — which is why the CN allow-list in step 34 exists.
33. **Trusted.** CertificateVerify checks out with the consumer's public key, so the peer holds the
    `service-consumer` private key. Both `Finished` HMACs verified → no message was altered;
    HKDF derives the application traffic keys. The handshake is done; HTTP follows.

*⑤ Producer API — HTTP inside the mTLS connection (steps 34–36).*

34. **The producer API call.** `GET /api/v1/greetings/himansu?lang=fr`, AES-GCM-encrypted, with the
    consumer's own token (`Authorization: Bearer`, scope `greetings.read`, `aud` service-producer,
    fetched from Keycloak's mTLS endpoint with client credentials, bound to the consumer's
    certificate, and cached). In the producer the checks run in this order:
    1. TLS already proved *who* the caller is (steps 32–33);
    2. `ClientCertificateFilter` reads the CN of the verified leaf and checks it is in
       `mtls.allowed-client-cns` — an unknown CN gets `403` even with a valid token;
    3. Spring Security checks the token (signature by `kid`, `iss`, `aud`, `exp`), then that its
       `cnf.x5t#S256` is the SHA-256 thumbprint of the certificate from steps 30–33 (RFC 8705,
       [20.10](#oauth2-rfc8705)), then the scope;
    4. the greeting template is read from PostgreSQL.
35. **The producer answers `200`.** `callerCn` is the CN from the client certificate (proof of
    step 30–33), `callerClientId` the `azp` of the consumer's token.
36. **The consumer answers its caller `200`.** It wraps the producer's greeting in `upstream` and
    adds its own `consumer` name and `callerClientId` (`insomnia-client`, from the token in step 19),
    over the one-way TLS connection from steps 15–18. The mTLS connection to the producer stays open
    in the HttpClient's connection pool, so the next call usually skips steps 20–33.

**The APIs in the diagram**

| Service | Endpoint | Transport | Client certificate | Access token | Returns |
|---|---|---|---|---|---|
| service-consumer | `GET /api/v1/hello/{name}?lang={code}` | one-way TLS, `:9443` | not asked for | scope `hello.read` (`aud` service-consumer) | `HelloResponse`: `consumer`, `callerClientId`, `upstream` (the producer's greeting) |
| service-consumer | `GET /actuator/health`, `/actuator/info`, `/.well-known/oauth-protected-resource` | one-way TLS | not asked for | none | status, build info, RFC 9728 metadata |
| service-producer | `GET /api/v1/greetings/{name}?lang={code}` | mTLS, `:8443` | required, CN allow-listed | scope `greetings.read` (`aud` service-producer), bound to the client certificate (RFC 8705) | `Greeting`: `message`, `language`, `servedBy`, `callerCn`, `callerClientId`, `timestamp` |
| service-producer | `GET /actuator/health` | mTLS | required, any CN from the CA | none | status |
| service-producer | `GET /actuator/info` | mTLS | required, CN allow-listed | none | build info |
| service-producer | `GET /.well-known/oauth-protected-resource` | mTLS | required, CN allow-listed | none | RFC 9728 metadata, `tls_client_certificate_bound_access_tokens: true` |

Seeded languages: `en`, `fr`, `es`, `de`, `hi`; any other `lang` gives `404`. Full status codes are in
the module READMEs ([consumer](service-consumer/README.md#api), [producer](service-producer/README.md#api)).

**Who holds what**

| File | Contains | Secret? | Read when | Answers |
|---|---|---|---|---|
| `ca.key` | CA private key | **yes** — never deployed, never committed | build time only (step ①) | — it *creates* trust by signing certificates |
| `ca.crt` | CA certificate (public key + name) | no | packed into every truststore, given to curl / Insomnia | — |
| `*-keystore.p12` | the service's **private key** + its certificate chain | **yes** — whoever has it *is* the service | startup → KeyManager; used in ③ and ④ | "Who am I?" → sends `Certificate`, signs `CertificateVerify` |
| `truststore.p12` | only `ca.crt` | no, but tampering matters: an added CA is trusted | startup → TrustManager; used in ④ | "Do I believe the peer?" → path validation to `mtls-demo-ca` |

Three things the diagram makes visible:

- **The certificate is public; the private key is the proof.** Sending `Certificate` proves nothing
  by itself. Only `CertificateVerify` — a signature over this handshake's transcript — shows the peer
  holds the matching private key, so a copied certificate is useless on its own.
- **The keystore speaks, the truststore judges.** Each side uses its own keystore to prove itself
  and its own truststore to check the other. Both truststores hold the same `ca.crt`, so a single CA
  makes both sides trust each other.
- **The consumer's keystore has two jobs.** The same `service-consumer` identity is the server
  certificate on `:9443` (step ③) and the client certificate towards the producer (step ④). Its
  truststore is only used for the outbound call: `:9443` asks callers for no certificate.

<a id="modules"></a>
## <span style="color:hsl(193,80%,58%)">2. 🧩 <a name="h-02-modules"><img src="images/icons/heading/README/02-modules.svg" height="36" align="middle" alt="Modules"></a></span>

| Module | Role | Docs |
|----|----|----|
| [`service-producer`](service-producer) | mTLS server; reads greetings from PostgreSQL; CN allow-list; Jasypt-encrypted DB password; OAuth 2.0 resource server (scope `greetings.read`) | [README](service-producer/README.md) |
| [`service-consumer`](service-consumer) | mTLS client; calls the producer with its client cert via an OpenFeign client ([`@FeignClient`][FeignClient]) on the SSL bundle, plus a client-credentials token bound to that certificate (RFC 8705); resource server for its own API (scope `hello.read`) | [README](service-consumer/README.md) |
| [`oauth-jwt`](oauth-jwt) | Library: `KidJwtDecoder` — validates access tokens with Auth0 java-jwt, key picked by `kid` from the JWKS via jwks-rsa; `CertificateBoundTokenValidator` — RFC 8705 check of `cnf.x5t#S256` against the client certificate | [README](oauth-jwt/README.md) |
| `docker-compose.yml` | PostgreSQL `19` for the producer (host port 5434); Keycloak `26.8.2` (host ports 8180 HTTP, 8543 HTTPS with client certificates) | [20.2](#oauth2-keycloak) |
| [`keycloak/realm-mtls-demo.json`](keycloak/realm-mtls-demo.json) | Realm `mtls-demo`: clients, scopes, demo user — imported on Keycloak's first start | [20.3](#oauth2-realm) |
| `keycloak/tls/`, [`keycloak/generate-certs.sh`](keycloak/generate-certs.sh) | Keycloak's HTTPS keystore and the truststore that checks client certificates, both from the demo CA | [20.10](#oauth2-rfc8705) |
| `certs/out/` (git-ignored) | Shared root CA (`ca.key`, `ca.crt`) + PEM copies for `curl` / `openssl`. Written by the generate scripts, or extracted from the committed stores ([Quick start](#quick-start)) | — |
| [`insomnia-certs/ca.crt`](insomnia-certs/ca.crt) | The demo CA certificate (public), for Insomnia's CA setting ([Insomnia collection](#insomnia)) | — |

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

| Script | Writes |
|---|---|
| `service-producer/src/main/resources/ssl/generate-certs.sh` | `main/…/ssl/service-producer-keystore.p12`, `main/…/ssl/truststore.p12`, `test/…/ssl/service-consumer-keystore.p12`, `test/…/ssl/service-unknown-keystore.p12` |
| `service-consumer/src/main/resources/ssl/generate-certs.sh` | `main/…/ssl/service-consumer-keystore.p12`, `main/…/ssl/truststore.p12` |
| `keycloak/generate-certs.sh` | `keycloak/tls/keycloak-keystore.p12`, `keycloak/tls/truststore.p12` (Keycloak's HTTPS port `8543`, [20.10](#oauth2-rfc8705)) |

```mermaid
flowchart TB
    subgraph shared ["certs/out (git-ignored)"]
        CA["ca.key + ca.crt<br/>mTLS Demo Root CA"]
    end
    PS["service-producer/…/ssl/generate-certs.sh"] -- "create CA if missing,<br/>sign leaf certs" --> CA
    CS["service-consumer/…/ssl/generate-certs.sh"] -- "create CA if missing,<br/>sign leaf cert" --> CA
    PS --> P1["main: service-producer-keystore.p12<br/>main: truststore.p12"]
    PS --> P2["test: service-consumer-keystore.p12<br/>test: service-unknown-keystore.p12"]
    CS --> C1["main: service-consumer-keystore.p12<br/>main: truststore.p12"]
    KS["keycloak/generate-certs.sh"] -- "reuse CA (never creates it),<br/>sign leaf cert" --> CA
    KS --> K1["keycloak/tls: keycloak-keystore.p12<br/>keycloak/tls: truststore.p12"]
```

All three scripts sign with the **same root CA**. Whichever service script runs first creates it;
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
- Both scripts write `certs/out/service-consumer.{crt,key}`, so the PEM pair there belongs to
  whichever script ran last. Either pair works for `curl`.
- **`certs/out` exists only on your disk.** No committed store contains `ca.key`. If you delete
  `certs/out`, the next script run creates a new CA, so run **all three** scripts afterwards. The CA
  *certificate* can always be re-extracted from a committed truststore ([Quick start](#quick-start), step 3).

<a id="security-goals"></a>
## <span style="color:hsl(0,75%,60%)">5. 🛡️ <a name="h-05-security-goals-and-threat-model"><img src="images/icons/heading/README/05-security-goals-and-threat-model.svg" height="36" align="middle" alt="Security goals and threat model"></a></span>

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

```mermaid
flowchart LR
    subgraph untrusted ["Untrusted network"]
        ATT(["Attacker:<br/>sniff · modify · impersonate"])
    end
    subgraph c ["service-consumer"]
        CK["keystore<br/>(private key)"]
        CT["truststore<br/>(CA)"]
    end
    subgraph p ["service-producer"]
        PK["keystore<br/>(private key)"]
        PT["truststore<br/>(CA)"]
        F["CN allow-list"]
        J["Jasypt master key<br/>(env var)"]
    end
    c <-- "TLS 1.3 tunnel" --> p
    ATT -. "sees only ciphertext" .-> c
    p -- "JDBC" --> DB[("PostgreSQL")]
```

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

<a id="crypto-building-blocks"></a>
## <span style="color:hsl(200,80%,55%)">6. 🧮 <a name="h-06-cryptographic-building-blocks"><img src="images/icons/heading/README/06-cryptographic-building-blocks.svg" height="36" align="middle" alt="Cryptographic building blocks"></a></span>

Everything in TLS and in Jasypt is assembled from a small set of primitives.

```mermaid
flowchart TB
    subgraph prim ["Primitives"]
        AES["AES<br/>symmetric cipher"]
        RSA["RSA<br/>asymmetric"]
        EC["X25519 / ECDH<br/>key agreement"]
        SHA["SHA-256/384/512<br/>hash"]
        RNG["CSPRNG<br/>random bytes"]
    end
    subgraph built ["Built from primitives"]
        HMAC["HMAC = hash + key"]
        SIG["Signature = hash + RSA-PSS"]
        HKDF["HKDF = HMAC-based KDF"]
        PBKDF2["PBKDF2 = iterated HMAC"]
        GCM["AES-GCM = AES + GHASH (AEAD)"]
        CBC["AES-CBC + IV"]
    end
    subgraph uses ["Used by"]
        TLS["TLS 1.3 handshake + records"]
        CERT["X.509 certificates"]
        P12["PKCS#12 stores"]
        JAS["Jasypt ENC(...)"]
    end
    SHA --> HMAC --> HKDF --> TLS
    HMAC --> PBKDF2
    SHA --> SIG
    RSA --> SIG --> CERT
    SIG --> TLS
    EC --> TLS
    AES --> GCM --> TLS
    AES --> CBC
    PBKDF2 --> P12
    CBC --> P12
    PBKDF2 --> JAS
    CBC --> JAS
    RNG --> TLS
    RNG --> JAS
```

<a id="symmetric-encryption"></a>
### <span style="color:hsl(20,80%,58%)">6.1 Symmetric encryption — AES</span>

One **shared secret key** both encrypts and decrypts. Fast (hardware AES-NI), used for bulk data.

| Property | Value |
|---|---|
| Algorithm | AES (Rijndael), NIST standard |
| Block size | 128 bits (16 bytes) |
| Key sizes | 128 / 192 / **256** bits — this project uses AES-256 everywhere |
| Problem | Both sides need the same key → how do they agree on it over an untrusted network? → **key exchange** (6.6) |

A block cipher alone only encrypts one 16-byte block, so it needs a **mode of operation**:

| Mode | How | Used in | Notes |
|---|---|---|---|
| **CBC** | each block XOR-ed with previous ciphertext block; first block with an **IV** | Jasypt, PKCS#12 | Needs padding; no built-in integrity |
| **GCM** | counter mode + GHASH authentication tag | TLS 1.3 / 1.2 records | **AEAD** — encryption + integrity in one (6.8) |

<a id="asymmetric-cryptography"></a>
### <span style="color:hsl(80,80%,50%)">6.2 Asymmetric cryptography — RSA and elliptic curves</span>

A **key pair**: the **private key** stays secret, the **public key** is shared freely (inside a
certificate). What one key does, only the other can undo/verify.

```mermaid
flowchart LR
    subgraph owner ["service-producer"]
        PRIV["🔒 private key<br/>(keystore only)"]
    end
    PUB["🔓 public key<br/>(inside certificate — public)"]
    PRIV -- "mathematically linked" --- PUB
    PRIV -- "sign" --> S["signature"]
    S -- "verify with" --> PUB
```

| Algorithm | Based on | Role here | Size |
|---|---|---|---|
| **RSA** | Difficulty of factoring large numbers | Certificate keys; signing `CertificateVerify`; CA signing certs | 2048-bit leaves, 4096-bit CA |
| **X25519** (ECDH on Curve25519) | Elliptic-curve discrete log | Ephemeral TLS key exchange | 253-bit (~128-bit security) |
| ECDSA / Ed25519 | Elliptic curves | Alternative cert key types (not used here) | — |

In TLS 1.3, **RSA is only used for signatures**, never to encrypt the session key — that job
belongs to ECDHE, which is what gives forward secrecy.

<a id="hash-functions"></a>
### <span style="color:hsl(300,70%,60%)">6.3 Hash functions — SHA-2</span>

A hash maps any input to a fixed-size **fingerprint**. One-way (can't reverse), collision-resistant
(can't find two inputs with the same hash), avalanche (1-bit change → totally different output).

| Function | Output | Used for |
|---|---|---|
| SHA-256 | 32 bytes | Cert signatures (`sha256WithRSAEncryption`), RSA-PSS in handshake, PKCS#12 MAC, cert fingerprints |
| SHA-384 | 48 bytes | TLS 1.3 transcript hash + HKDF for `TLS_AES_256_GCM_SHA384` |
| SHA-512 | 64 bytes | Jasypt's HMAC-SHA512 inside PBKDF2 |

<a id="mac-and-hmac"></a>
### <span style="color:hsl(165,80%,45%)">6.4 MAC and HMAC</span>

A **MAC** (Message Authentication Code) is a keyed checksum: only someone with the key can
produce or verify it, so it proves **integrity + origin** for symmetric-key holders.

**HMAC** builds a MAC from a hash: `HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))`.

| Where HMAC appears | Purpose |
|---|---|
| TLS 1.3 `Finished` message | HMAC over the whole handshake transcript — proves nobody altered any handshake message |
| HKDF (TLS key schedule) | Extract/expand keys from the ECDHE secret |
| PBKDF2 (PKCS#12, Jasypt) | Pseudo-random function iterated over password + salt |
| PKCS#12 integrity MAC | HMAC-SHA256 over the whole `.p12` — detects tampering / wrong password |

<a id="digital-signatures"></a>
### <span style="color:hsl(45,80%,50%)">6.5 Digital signatures — RSA-PSS</span>

A signature is "a MAC anyone can verify": created with the **private** key, verified with the
**public** key. It proves the signer holds the private key and the data wasn't changed.

```mermaid
sequenceDiagram
    participant S as Signer (holds private key)
    participant V as Verifier (has public key from certificate)
    S->>S: h = SHA-256(message)
    S->>S: sig = RSA-PSS-Sign(privateKey, h, random salt)
    S->>V: message + sig
    V->>V: h' = SHA-256(message)
    V->>V: RSA-PSS-Verify(publicKey, h', sig)
    Note over V: valid → signer owns the key AND message unchanged
```

| Signature | Where | Scheme |
|---|---|---|
| CA → certificate | Each cert's body signed by CA key | `sha256WithRSAEncryption` (PKCS#1 v1.5) |
| Server `CertificateVerify` | Producer signs handshake transcript | `rsa_pss_rsae_sha256` (verified with `openssl s_client`) |
| Client `CertificateVerify` | Consumer signs handshake transcript | `rsa_pss_rsae_sha256` |

**PSS** (Probabilistic Signature Scheme) adds a random salt to each signature and has a
security proof; TLS 1.3 **requires** PSS for RSA handshake signatures (PKCS#1 v1.5 is only
allowed inside certificates).

<a id="key-exchange"></a>
### <span style="color:hsl(260,60%,65%)">6.6 Key exchange — ECDHE and forward secrecy</span>

**Diffie-Hellman** lets two parties derive the same secret over a public channel without ever
sending it. **E**phemeral **E**lliptic-**C**urve DH (ECDHE) does this with a fresh key pair per
connection.

```mermaid
sequenceDiagram
    participant C as Consumer
    participant P as Producer
    C->>C: random a → public A = a·G (X25519)
    P->>P: random b → public B = b·G
    C->>P: key_share A (ClientHello)
    P->>C: key_share B (ServerHello)
    C->>C: secret = a·B
    P->>P: secret = b·A
    Note over C,P: a·B = a·b·G = b·A → same shared secret<br/>attacker sees only A and B — can't compute it
    Note over C,P: a and b are discarded after the handshake
```

**Forward secrecy:** because `a` and `b` are thrown away, recording today's traffic and
stealing `service-producer`'s RSA private key next year **does not** let anyone decrypt it —
the RSA key only *signed* the handshake, it never protected the session key.

**Why the signature matters:** plain DH is anonymous — a MITM could run DH with both sides.
The server's `CertificateVerify` signature (and the client's, in mTLS) binds the DH values to
certificate identities, defeating the MITM.

<a id="key-derivation"></a>
### <span style="color:hsl(120,60%,45%)">6.7 Key derivation — HKDF and PBKDF2</span>

A **KDF** turns some secret material into one or more properly-sized cryptographic keys.

| KDF | Input | Speed | Used by |
|---|---|---|---|
| **HKDF** (HMAC-based extract-and-expand, RFC 5869) | High-entropy secret (ECDHE output) | Fast — input is already strong | TLS 1.3 key schedule (10.6) |
| **PBKDF2** (PKCS#5 v2, RFC 8018) | Low-entropy **password** + salt | **Deliberately slow** (iterations) to resist guessing | PKCS#12 stores (2048–10000 iters), Jasypt (1000 iters) |

```mermaid
flowchart LR
    PW["password<br/>(changeit / master key)"] --> KDF["PBKDF2<br/>PRF = HMAC-SHA256/512<br/>× N iterations"]
    SALT["random salt"] --> KDF
    KDF --> KEY["256-bit AES key"]
    KEY --> AES["AES-256-CBC"]
    IV["random IV"] --> AES
    DATA["plaintext"] --> AES --> CT["ciphertext"]
```

<a id="aead"></a>
### <span style="color:hsl(30,80%,55%)">6.8 AEAD — AES-GCM</span>

**A**uthenticated **E**ncryption with **A**ssociated **D**ata encrypts *and* authenticates in
one step. Every TLS 1.3 record is AEAD-protected.

```mermaid
flowchart LR
    K["write key<br/>(from HKDF)"] --> G["AES-256-GCM"]
    N["nonce = write_iv ⊕ sequence#"] --> G
    AD["associated data<br/>(record header)"] --> G
    PT["plaintext HTTP bytes"] --> G
    G --> CT["ciphertext"]
    G --> TAG["16-byte auth tag"]
```

- Receiver recomputes the tag; any flipped bit → tag mismatch → `bad_record_mac` alert, connection dropped.
- The nonce includes the **record sequence number**, so replayed or reordered records fail.
- Contrast: AES-CBC (Jasypt, PKCS#12) needs a separate MAC for integrity — PKCS#12 adds an HMAC-SHA256; Jasypt relies on padding checks.

<a id="salt-iv-nonce"></a>
### <span style="color:hsl(340,70%,60%)">6.9 Salt, IV, nonce and randomness</span>

| Term | Secret? | Must be | Feeds | Purpose | Examples here |
|---|---|---|---|---|---|
| **Salt** | No — stored in clear | Random, unique per derivation | KDF (PBKDF2) | Same password → different key; defeats rainbow tables and cross-value comparison | 16 B in Jasypt `ENC`, 8–20 B in `.p12` |
| **IV** (Initialisation Vector) | No — stored in clear | Unpredictable for CBC | Cipher (CBC) | Same key + same plaintext → different ciphertext | 16 B in Jasypt `ENC` and `.p12` |
| **Nonce** ("number used once") | No | **Never repeat** with the same key | Cipher (GCM) | Uniqueness of every encryption; repeat = catastrophic | TLS record nonce = IV ⊕ seq# |
| **Random** (ClientHello/ServerHello) | No | Fresh per handshake | Key schedule | Makes every session's keys unique; anti-replay | 32 B each |
| **Ephemeral key** | **Yes** — discarded after use | Fresh per handshake | ECDHE | Forward secrecy | X25519 key share |

All of these come from a **CSPRNG** ([`SecureRandom`][SecureRandom] in Java, `/dev/urandom`-backed in OpenSSL).
Weak randomness breaks everything above it.

<a id="pki"></a>
## <span style="color:hsl(193,80%,58%)">7. 📜 <a name="h-07-pki-keys-certificates-and-cas"><img src="images/icons/heading/README/07-pki-keys-certificates-and-cas.svg" height="36" align="middle" alt="PKI — keys, certificates and CAs"></a></span>

| Term | What it is | In this project |
|---|---|---|
| **Key pair** | Private + public key (6.2) | RSA-2048 per service, RSA-4096 for the CA |
| **Certificate** | CA-signed statement: *"this public key belongs to this identity, for these purposes, until this date"* | `service-producer.crt`, `service-consumer.crt`, `service-unknown.crt` |
| **CA** | Entity whose signature relying parties trust | `mTLS Demo Root CA` |
| **Root CA** | Self-signed CA (issuer = subject); trust is *configured*, not proven | `ca.crt` in both truststores |
| **Intermediate CA** | CA signed by the root, used for day-to-day issuing so the root key can stay offline | not used (demo) |
| **Leaf / end-entity** | Cert for an actual service, `CA:FALSE` | the three service certs |
| **PKI** | The whole system: CAs, certs, policies, revocation, stores | this repo's scripts + stores |

<a id="chain-of-trust"></a>
### <span style="color:hsl(20,80%,58%)">7.1 Certificate Authority and chain of trust</span>

```mermaid
flowchart TB
    ROOT["🏛️ mTLS Demo Root CA<br/>self-signed · RSA-4096 · CA:TRUE<br/>SHA-256 fp 86:1A:4B:…:B3:82"]
    ROOT -- "signs" --> PROD["service-producer<br/>CA:FALSE · serverAuth, clientAuth"]
    ROOT -- "signs" --> CONS["service-consumer<br/>CA:FALSE · serverAuth, clientAuth"]
    ROOT -- "signs" --> UNK["service-unknown<br/>CA:FALSE · (negative test)"]
    TS1["producer truststore.p12"] -. "trusts" .-> ROOT
    TS2["consumer truststore.p12"] -. "trusts" .-> ROOT
```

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

| | `mTLS Demo Root CA` | Public CA (Let's Encrypt, DigiCert) |
|---|---|---|
| Root certificate | self-signed | self-signed |
| Trusted by | only where you copied `ca.crt`: two truststores, curl `--cacert`, Insomnia | every OS, browser and JDK `cacerts`, by default |
| How it got trusted | you put it there | yearly audits (WebTrust), CA/Browser Forum rules, browser root programs |
| Signs for | anything you want | only names whose owner proves control (ACME challenges) |
| Fits | internal service-to-service mTLS | public websites |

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

| Check | Proves | Needs |
|---|---|---|
| Chain leads to `ca.crt` in my truststore | this public key belongs to `service-producer` (the CA vouches for it) | **certificate** |
| `CertificateVerify` checks out with that public key | the peer holds that key, now, in this handshake | **key pair** |

The attacker fails one of them either way: their own key has no certificate from your CA naming it
`service-producer`, and with the real producer certificate they lack the private key.

What a certificate carries besides the key:

| Field | Why the bare key can't do it |
|---|---|
| Subject / SAN (`CN=service-producer`, `localhost`) | links the key to a name; hostname verification and the CN allow-list depend on it |
| Issuer + CA signature | someone you trust vouches for that link |
| Validity (`notBefore` / `notAfter`) | a stolen key stops working eventually |
| Key Usage / EKU (`serverAuth`, `clientAuth`, `CA:FALSE`) | limits what the key may do; a leaf can't act as a CA |
| Serial number | revocation (CRL / OCSP) |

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

```mermaid
sequenceDiagram
    participant S as generate-certs.sh (applicant)
    participant CA as Root CA (ca.key)
    S->>S: openssl req -newkey rsa:2048 → service-producer.key (private)
    S->>S: build CSR: public key + subject CN=service-producer
    S->>S: sign CSR with own private key (proof of possession)
    S->>CA: service-producer.csr (PKCS#35;10)
    CA->>CA: verify CSR signature
    CA->>CA: add issuer, serial, validity, extensions (SAN, EKU, keyUsage, basicConstraints)
    CA->>CA: sign TBSCertificate with ca.key (SHA-256 + RSA)
    CA->>S: service-producer.crt (X.509 v3)
    S->>S: openssl pkcs12 -export → keystore.p12 (key + cert + CA)
```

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

| File | Made by | With | Contains |
|---|---|---|---|
| `service-consumer.key` | **the service** (step 1) | random numbers | private key |
| `service-consumer.csr` | **the service** (step 2) | its own private key signs it | "I am CN=service-consumer, here is my public key" — a request only |
| `service-consumer.crt` | **the CA** (step 3) | `ca.key` signs it | same name and public key + SAN/EKU + issuer + validity + CA signature |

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
private key. Both `generate-certs.sh` scripts write them, so the copy in `certs/out` comes from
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
> its own stores use it — the other service then no longer trusts it. Run the other service's
> script too, and copy the new `ca.crt` to `insomnia-certs/`.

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

| Extension | Critical? | Meaning |
|---|---|---|
| `basicConstraints` | yes | `CA:FALSE` → this cert may not sign other certs. The CA has `CA:TRUE` |
| `keyUsage` | yes | Raw key operations: `digitalSignature` (sign handshake), `keyEncipherment` (legacy RSA key transport). CA: `keyCertSign, cRLSign` |
| `extendedKeyUsage` | no | Protocol roles: `serverAuth` = may be a TLS server, `clientAuth` = may be a TLS client. Both set so one identity works in both directions |
| `subjectAltName` | no | Names the cert is valid for — **used for hostname verification** |
| `subjectKeyIdentifier` / `authorityKeyIdentifier` | no | Key IDs that link a cert to its issuer's key, which helps path building when a CA has several keys. OpenSSL 3 adds both automatically; the scripts don't ask for them |

*Critical* = a validator that doesn't understand the extension must reject the cert.

<a id="path-validation"></a>
### <span style="color:hsl(165,80%,45%)">7.4 Certificate path validation (PKIX)</span>

What the JSSE [`TrustManager`][TrustManager] does with the chain the peer sends (RFC 5280):

```mermaid
flowchart TB
    START(["peer sends: leaf + CA cert"]) --> BUILD{"Build path from leaf<br/>to a cert in MY truststore?"}
    BUILD -- "no" --> F1["❌ PKIX path building failed<br/>alert: certificate_unknown (JSSE)"]
    BUILD -- "yes" --> SIG{"Every signature in path<br/>verifies with issuer's public key?"}
    SIG -- "no" --> F2["❌ bad_certificate"]
    SIG -- "yes" --> DATE{"now within notBefore…notAfter<br/>for every cert?"}
    DATE -- "no" --> F3["❌ certificate_expired"]
    DATE -- "yes" --> BC{"Issuers have CA:TRUE<br/>+ keyCertSign?"}
    BC -- "no" --> F4["❌ bad_certificate"]
    BC -- "yes" --> EKU{"Leaf EKU allows role?<br/>(serverAuth / clientAuth)"}
    EKU -- "no" --> F5["❌ certificate_unknown"]
    EKU -- "yes" --> HOST{"Client side only:<br/>SAN matches host?"}
    HOST -- "no" --> F6["❌ No subject alternative<br/>names matching …"]
    HOST -- "yes" --> OK(["✅ peer authenticated"])
```

<a id="hostname-verification"></a>
### <span style="color:hsl(45,80%,50%)">7.5 Hostname verification — SAN vs CN</span>

| Field | Checked by | Question it answers |
|---|---|---|
| **SAN** (`subjectAltName`) | The **client** (consumer's Feign → JDK HttpClient, `curl`) | "Is this cert valid for the host I dialled?" — `https://localhost:8443` must match `DNS:localhost` |
| **CN** (Common Name) | Our **producer's** `ClientCertificateFilter` | "Which service is calling me?" — must be `service-consumer` |

Modern TLS clients **ignore CN for hostname checks** (RFC 6125) — SAN is mandatory. Calling
`https://127.0.0.1:8443` works because of `IP:127.0.0.1`; calling `https://myhost:8443` would
fail until `DNS:myhost` is added to the SAN and the cert reissued.

#### Q&A — Does the certificate have a hostname?

**Q: Does the certificate have a hostname?**

**A:** Yes, the three service certificates do. The hostnames are in the **Subject Alternative Name
(SAN)** field. The CA certificate has no SAN at all.

| Certificate | Common Name (CN) | Hostnames it's valid for (SAN) |
|---|---|---|
| service-producer | `service-producer` | `service-producer`, `localhost`, `127.0.0.1` |
| service-consumer | `service-consumer` | `service-consumer`, `localhost`, `127.0.0.1` |
| service-unknown (test) | `service-unknown` | `service-unknown`, `localhost`, `127.0.0.1` |
| mTLS Demo Root CA | `mTLS Demo Root CA` | none |

The generate scripts set these with `subjectAltName=DNS:${name},DNS:localhost,IP:127.0.0.1`.

- **Clients check the SAN.** The consumer, curl and Insomnia each confirm that the host they called
  is listed in the producer's SAN. That's why both `https://localhost:8443` and
  `https://127.0.0.1:8443` work. Calling `https://myhost:8443` fails with
  `No name matching myhost found` until `myhost` is added to the SAN and the certificate is reissued.
- **The CN isn't used as a hostname.** Modern clients ignore it for hostname checks. Here the CN only
  identifies the caller: the producer's filter compares the client certificate's CN with its allow-list.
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

| Mechanism | How | Used here? |
|---|---|---|
| **CRL** (Certificate Revocation List) | CA publishes a signed list of revoked serials | No |
| **OCSP** | Client asks the CA's responder "is serial X still good?" | No |
| **OCSP stapling** | Server attaches a fresh OCSP response in the handshake | No |
| **Short-lived certs** | Certs valid for hours/days; no revocation needed | Recommended for production (cert-manager, SPIFFE) |

In this demo, "revoking" a service = regenerate the CA (run both scripts) or remove the CN
from `mtls.allowed-client-cns`.

<a id="stores-and-formats"></a>
## <span style="color:hsl(30,80%,55%)">8. 🗄️ <a name="h-08-keystores-truststores-and-file-formats"><img src="images/icons/heading/README/08-keystores-truststores-and-file-formats.svg" height="36" align="middle" alt="Keystores, truststores and file formats"></a></span>

<a id="keystore-vs-truststore"></a>
### <span style="color:hsl(20,80%,58%)">8.1 Keystore vs truststore</span>

Same file format (PKCS#12); different **contents** and **role**.

| | Keystore | Truststore |
|---|---|---|
| Answers | *"Who am I?"* | *"Whom do I trust?"* |
| Contains | **PrivateKeyEntry**: own private key + own cert + chain (CA cert) | **trustedCertEntry**: CA certificate(s) only — no private keys |
| Secret? | **Yes** — possession = ability to impersonate the service | No, but tamper-sensitive: adding a CA = trusting everything it signs |
| JSSE component | [`KeyManager`][KeyManager] — picks cert, signs `CertificateVerify` | [`TrustManager`][TrustManager] — runs path validation (7.4) |
| Spring Boot | `spring.ssl.bundle.jks.<name>.keystore.*` + `key.alias` | `spring.ssl.bundle.jks.<name>.truststore.*` |

```mermaid
flowchart LR
    subgraph C ["service-consumer"]
        CKS["service-consumer-keystore.p12<br/>🔒 key + cert"]
        CTS["truststore.p12<br/>CA"]
    end
    subgraph P ["service-producer"]
        PKS["service-producer-keystore.p12<br/>🔒 key + cert"]
        PTS["truststore.p12<br/>CA"]
    end
    PKS -- "① server cert + CertificateVerify<br/>validated by consumer truststore" --> CTS
    CKS -- "② client cert + CertificateVerify<br/>validated by producer truststore" --> PTS
```

| File | Role | Entry | Alias |
|---|---|---|---|
| `service-producer/…/ssl/service-producer-keystore.p12` | keystore | PrivateKeyEntry (key + leaf + CA) | `service-producer` |
| `service-producer/…/ssl/truststore.p12` | truststore | trustedCertEntry | `mtls-demo-ca` |
| `service-consumer/…/ssl/service-consumer-keystore.p12` | keystore | PrivateKeyEntry | `service-consumer` |
| `service-consumer/…/ssl/truststore.p12` | truststore | trustedCertEntry | `mtls-demo-ca` |

#### Q&A — Are `ca.key` and `ca.crt` inside the service keystores?

**Q: Are the CA key and certificate inside `service-consumer-keystore.p12` and
`service-producer-keystore.p12`?**

**A:** The CA **certificate** is; the CA **key** is not. Each keystore has one `PrivateKeyEntry`
(alias `service-consumer` / `service-producer`) with a chain of length 2:

| Inside each keystore | |
|---|---|
| The service's own private key (RSA-2048) | ✅ the only private key |
| The service's own certificate (`CN=service-…`) | ✅ its public key matches that private key |
| CA certificate (`CN=mTLS Demo Root CA`, RSA-4096) | ✅ second entry in the chain |
| **CA private key (`ca.key`)** | ❌ |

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

| Store used as truststore | Trusts | Producer's chain |
|---|---|---|
| `truststore.p12` | `CN=mTLS Demo Root CA` | ✅ trusted |
| `service-consumer-keystore.p12` | `CN=service-consumer` (own leaf only) | ❌ `PKIX path building failed … unable to find valid certification path` |
| truststore rebuilt from the keystore (above) | `CN=mTLS Demo Root CA` | ✅ trusted |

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

```mermaid
flowchart LR
    PW["store password<br/>changeit"] --> KDF1["PBKDF2-HMAC-SHA256<br/>salt + 2048 it."] --> K1["AES-256 key"] --> ENC["AES-256-CBC + IV<br/>encrypt key bag / cert bag"]
    PW --> KDF2["PBKDF2 (MAC key)"] --> MAC["HMAC-SHA256 over contents<br/>→ wrong password / tamper detected"]
```

The same **PBES2 = PBKDF2 + AES-CBC** pattern protects Jasypt `ENC(...)` values (section 13).
The store password (`changeit`) is therefore the only thing protecting the private key at rest —
replace it for anything real.

<a id="file-formats"></a>
### <span style="color:hsl(300,70%,60%)">8.4 File formats — PEM, DER, PKCS#1/#8/#10/#12, JKS</span>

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

```mermaid
flowchart LR
    KEY["service.key<br/>PEM · PKCS#8"] --> P12["service-keystore.p12<br/>PKCS#12"]
    CRT["service.crt<br/>PEM · X.509"] --> P12
    CA["ca.crt<br/>PEM"] --> P12
    CA --> TS["truststore.p12"]
    P12 -- "openssl pkcs12 -nokeys" --> CRT
    P12 -- "openssl pkcs12 -nocerts -nodes" --> KEY
    CRT <-- "openssl x509 -outform DER/PEM" --> DER["service.der<br/>DER"]
```

<a id="tcp-ip-model"></a>
## <span style="color:hsl(170,75%,48%)">9. 🌐 <a name="h-09-tcp-ip-model-how-a-tls-call-travels"><img src="images/icons/heading/README/09-tcp-ip-model-how-a-tls-call-travels.svg" height="36" align="middle" alt="TCP/IP model — how a TLS call travels"></a></span>

Every call in this project is HTTP inside TLS inside TCP inside IP. TLS protects only what it
wraps: the layers below it still carry addresses, ports and sizes in the clear. This section
follows one real mTLS call (`GET /api/v1/greetings/himansu?lang=fr` to the producer) down the
client's stack and back up the server's. The numbers come from a live run: curl 8.18 (OpenSSL 3.5,
the same TLS stack as Insomnia) against the producer on JDK 25, traced as in
[14.1](#tls-handshake-trace).

> **Two things have changed since that run.** It predates OAuth, so the request carries no
> `Authorization` header: today the producer answers it with `401`, and a bearer token adds about
> 0.9 KB (an `insomnia-client` token is about 900 characters). The producer also ran on a JDK 25
> update from before October 2026, so the key exchange is plain `x25519`. JDK 27, which this
> project runs on now, and JDK 25.0.5 (the October 2026 update) and later negotiate the hybrid
> `X25519MLKEM768`, which makes the ServerHello about 1.2 KB instead of 122 bytes. The other
> numbers are from that run.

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

| # | Layer | Job | Unit | Addressed by | In this call | Handled by |
|---|---|---|---|---|---|---|
| 4 | Application | What is said, and keeping it secret | HTTP message in TLS records | host name + path | HTTP/1.1 inside TLS 1.3 | The JVM: Spring MVC, Tomcat, JSSE [`SSLEngine`][SSLEngine] |
| 3 | Transport | Reliable, ordered bytes between two programs | Segment | Port | TCP, client port `43364` → `8443` | Linux kernel (TCP); Tomcat [`NioEndpoint`][NioEndpoint] owns the socket |
| 2 | Internet | Delivering packets between hosts | Packet | IP address | IPv6 `::1` → `::1` | Linux kernel (routing) |
| 1 | Network access (network interface) | Moving frames across one link | Frame | MAC address | Loopback `lo` (one machine) | Kernel driver; network card and switch between machines |

TLS has no layer of its own. It runs at the bottom of the application layer: to TCP and the
routers it is just application data on port 8443, and to HTTP it is a secure pipe. The
seven-layer OSI model — a reference model, not what the software implements — splits the same
work more finely, and TLS fits it only roughly:

| OSI layer | TCP/IP layer | In this call |
|---|---|---|
| 7 Application | 4 Application | HTTP request and JSON response |
| 6 Presentation | 4 Application | TLS record encryption (AES-256-GCM), X.509 certificates |
| 5 Session | 4 Application | TLS handshake, session tickets |
| 4 Transport | 3 Transport | TCP |
| 3 Network | 2 Internet | IPv6 (or IPv4) |
| 2 Data link | 1 Network access | Loopback here; Ethernet or Wi-Fi between machines |
| 1 Physical | 1 Network access | None on loopback; cable or radio between machines |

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

| Step | Bytes added | Total |
|---|---|---|
| HTTP request | — | 110 |
| Inner content type: the record's real type (`application_data`), hidden inside the encryption | +1 | 111 |
| AES-256-GCM: the ciphertext is as long as the plaintext, plus a 16-byte authentication tag | +16 | 127, shown in the trace as `READ: TLSv1.2 application_data, length = 127` |
| Record header: type, legacy version `0x0303`, length | +5 | **132 bytes handed to TCP** |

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
- **The ClientHello is 1,564 bytes** mostly because OpenSSL 3.5 also sends a post-quantum hybrid
  key share (`X25519MLKEM768`, group 4588). The JDK 25 update the producer ran on didn't support
  it, so the producer picked `x25519`. JDK 27, which this project now runs on, does, and so does
  JDK 25.0.5 and later: against either, the same handshake negotiates `X25519MLKEM768` (see
  [10.4](#negotiated-parameters)).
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

```mermaid
sequenceDiagram
    participant C as curl / Insomnia
    participant P as service-producer :8443
    rect rgba(100,150,255,0.15)
    Note over C,P: 3 · Transport — TCP handshake (kernels)
    C->>P: SYN
    P->>C: SYN-ACK
    C->>P: ACK
    end
    rect rgba(255,170,60,0.15)
    Note over C,P: 4 · Application — TLS 1.3 handshake
    C->>P: ClientHello (1,564 B · SNI localhost · key shares)
    P->>C: ServerHello (122 B · x25519, about 1.2 KB with X25519MLKEM768)
    P->>C: {EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify, Finished} (3,030 B)
    C->>P: {Certificate, CertificateVerify, Finished} (2,559 + 264 + 52 B)
    P->>C: {NewSessionTicket} (2,480 B)
    end
    rect rgba(80,200,120,0.15)
    Note over C,P: 4 · Application — HTTP inside TLS
    C->>P: {GET /api/v1/greetings/himansu?lang=fr} (110 B)
    P->>C: {HTTP/1.1 200 + JSON} (260 B)
    end
    rect rgba(160,160,160,0.15)
    Note over C,P: Close — TLS first, then TCP (ACKs omitted)
    C->>P: {close_notify}
    P->>C: {close_notify}
    C->>P: FIN
    P->>C: FIN
    end
```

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

```mermaid
flowchart LR
    subgraph CL["curl / Insomnia — encapsulation"]
        direction TB
        A4["4 · Application<br/>HTTP 110 B → TLS record 132 B"] --> A3["3 · Transport<br/>+ TCP header 32 B → segment 164 B"]
        A3 --> A2["2 · Internet<br/>+ IPv6 header 40 B → packet 204 B"]
        A2 --> A1["1 · Network access<br/>loopback frame"]
    end
    subgraph PR["service-producer — decapsulation"]
        direction BT
        B1["1 · Network access<br/>frame removed"] --> B2["2 · Internet<br/>IPv6 header removed"]
        B2 --> B3["3 · Transport<br/>TCP header removed → 132 B to Tomcat's socket"]
        B3 --> B4["4 · Application<br/>JSSE checks the tag, decrypts → 110 B of HTTP → Spring MVC"]
    end
    CL -- "lo" --> PR
```

| Layer | Adds | What the header holds (this call) | Size so far |
|---|---|---|---|
| HTTP | — | `GET /api/v1/greetings/himansu?lang=fr HTTP/1.1` and three headers | 110 B |
| TLS | 1-byte inner type, 16-byte GCM tag, 5-byte record header | Type `application_data`, version `0x0303`, length 127. Everything else is ciphertext | 132 B |
| TCP | 20-byte header + 12 bytes of options (Linux adds timestamps) | Ports `43364 → 8443`, sequence and acknowledgment numbers, flags, window | 164 B |
| IP | 40-byte IPv6 header (IPv4: 20) | `::1 → ::1`, next header 6 (TCP), hop limit | 204 B |
| Network access | Loopback: never leaves the kernel. Ethernet: 14-byte header + 4-byte checksum | MAC addresses, EtherType `0x86DD` (IPv6) | 222 B on Ethernet |

Only 110 of the 222 bytes on an Ethernet wire are the request itself, and an observer can read
none of those 110.

<a id="tcp-ip-debugging"></a>
### <span style="color:hsl(193,80%,58%)">9.8 What each layer reveals, and how each one fails</span>

| Layer | An on-path observer sees | Typical failure → error | Look with |
|---|---|---|---|
| 4 Application — HTTP | Nothing: method, path, headers and body are encrypted | `401` (no or invalid token), `403` (CN not allow-listed, or scope missing), `404`, `502` from the consumer | `curl -v` (`>` and `<` lines), service logs |
| 4 Application — TLS | The whole ClientHello (SNI, offered cipher suites, ALPN), then only record types and sizes. TLS 1.2 would also show both certificates | Untrusted server certificate or name not in the SAN → curl `60`; no client certificate → alert `certificate_required`, curl `56`; wrong `.p12` passphrase → curl `58` | `openssl s_client` ([14](#inspecting-the-material)), `-Ptls-debug` ([14.1](#tls-handshake-trace)), Insomnia's Timeline ([19.5](#insomnia-troubleshooting)) |
| 3 Transport — TCP | Ports, sequence numbers, timing, sizes | Nothing listening on the port: the kernel answers `SYN` with `RST`, so `Connection refused` (curl `7`). A firewall drops the `SYN`: timeout (curl `28`) | `ss -ltnp 'sport = :8443'`, `ss -tn` |
| 2 Internet — IP | Source and destination addresses | `Network is unreachable`, `No route to host` (curl `7`) | `ip addr`, `ip route get 127.0.0.1`, `ping` |
| 1 Network access | MAC addresses, on the local link only | Link down, Wi-Fi dropped; only between machines | `ip link`, `ethtool` |

To see all four layers of real packets at once, capture the loopback interface with
`sudo tcpdump -i lo -nn 'tcp port 8443'` or Wireshark. The IP and TCP headers are in clear,
followed by TLS records whose contents stop being readable after the ServerHello.

<a id="tls-protocol"></a>
## <span style="color:hsl(200,80%,55%)">10. 🔐 <a name="h-10-tls-protocol"><img src="images/icons/heading/README/10-tls-protocol.svg" height="36" align="middle" alt="TLS protocol"></a></span>

TLS sits between HTTP and TCP ([section 9](#tcp-ip-model)). This section covers what happens inside it.

<a id="tls-layers"></a>
### <span style="color:hsl(20,80%,58%)">10.1 TLS layers — handshake and record protocol</span>

```mermaid
flowchart TB
    HTTP["HTTP/1.1 — GET /api/v1/greetings/…"]
    subgraph TLS ["TLS 1.3"]
        HS["Handshake protocol<br/>negotiate version, suite, keys · authenticate peers"]
        AL["Alert protocol<br/>errors / close_notify"]
        REC["Record protocol<br/>fragment · AEAD encrypt (AES-256-GCM) · sequence numbers"]
        HS --> REC
        AL --> REC
    end
    TCP["TCP :8443"]
    HTTP --> REC --> TCP
```

- **Handshake** runs once per connection: agrees on parameters, authenticates both sides, derives keys.
- **Record layer** then carries every byte (HTTP included) as encrypted, authenticated records.
- **HTTPS** is simply HTTP carried over TLS.

<a id="tls12-vs-tls13"></a>
### <span style="color:hsl(80,80%,50%)">10.2 TLS 1.2 vs TLS 1.3</span>

Both are enabled (`enabled-protocols: TLSv1.3,TLSv1.2`); TLS 1.3 is preferred and is what the
services negotiate. TLS 1.1 and below are refused.

| | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Round trips before data | 2-RTT | **1-RTT** |
| Key exchange | RSA key transport *or* (EC)DHE | **(EC)DHE only** — forward secrecy mandatory |
| Handshake encryption | Certificates sent **in clear** | Everything after `ServerHello` **encrypted** (certs hidden from observers) |
| Cipher modes | CBC, GCM, … (many weak options) | **AEAD only** (AES-GCM, ChaCha20-Poly1305) |
| RSA signature | PKCS#1 v1.5 allowed | **RSA-PSS** required |
| Key derivation | PRF | HKDF with a clear key schedule |
| Suite naming | `ECDHE-RSA-AES256-GCM-SHA384` (kx + auth + cipher + hash) | `TLS_AES_256_GCM_SHA384` (cipher + hash only; kx/auth negotiated separately) |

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

<a id="the-mtls-handshake"></a>
### <span style="color:hsl(45,80%,50%)">10.5 The mTLS handshake step by step (TLS 1.3)</span>

```mermaid
sequenceDiagram
    autonumber
    participant C as service-consumer<br/>(Feign → JDK HttpClient)
    participant P as service-producer<br/>(Tomcat, client-auth=need)

    C->>P: ClientHello: versions [1.3,1.2], suites, supported_groups, key_share(ML-KEM-768 key + X25519 pub A), signature_algorithms, random
    P->>C: ServerHello: TLS 1.3, TLS_AES_256_GCM_SHA384, key_share(ML-KEM-768 ciphertext + X25519 pub B), random
    Note over C,P: hybrid shared secret (ML-KEM + ECDHE) → HKDF → handshake traffic keys<br/>🔒 everything below is encrypted
    P->>C: EncryptedExtensions
    P->>C: CertificateRequest: acceptable CA = "mTLS Demo Root CA", sig algs
    P->>C: Certificate: [service-producer leaf, CA]
    P->>C: CertificateVerify: RSA-PSS-SHA256 signature over transcript hash
    P->>C: Finished: HMAC over transcript
    Note over C: TrustManager path validation (7.4)<br/>SAN "localhost" ✓ · verify signature with producer public key ✓<br/>verify Finished HMAC ✓
    C->>P: Certificate: [service-consumer leaf, CA]
    C->>P: CertificateVerify: RSA-PSS-SHA256 signature with consumer private key
    C->>P: Finished: HMAC over transcript
    Note over P: TrustManager path validation ✓<br/>signature proves consumer owns the key ✓<br/>verify Finished ✓
    Note over C,P: HKDF → application traffic keys
    C->>P: 🔒 GET /api/v1/greetings/himansu?lang=fr
    Note over P: ClientCertificateFilter: CN=service-consumer ∈ allow-list ✓
    P->>C: 🔒 200 {"message":"Bonjour, himansu !", "callerCn":"service-consumer", …}
```

| Step | Message | Why it matters |
|---|---|---|
| 1–2 | Hello messages + key shares | Agree on TLS 1.3 + suite; exchange ephemeral key shares (X25519MLKEM768 on JDK 27: X25519 plus post-quantum ML-KEM-768) |
| 3 | EncryptedExtensions | First encrypted message — rest of handshake hidden from observers |
| 4 | **CertificateRequest** | Sent only because `client-auth: need`; lists acceptable CA names from the producer truststore |
| 5–6 | Server Certificate + **CertificateVerify** | Cert is public; the signature proves the producer holds the private key *for this specific handshake* |
| 7 | Server Finished | HMAC over all messages — detects any tampering with the handshake |
| 8–10 | Client Certificate + CertificateVerify + Finished | The "mutual" in mTLS — same proof, other direction |
| 11–12 | Application data | HTTP inside AES-256-GCM records |

<a id="key-schedule"></a>
### <span style="color:hsl(260,60%,65%)">10.6 TLS 1.3 key schedule</span>

```mermaid
flowchart TB
    Z["0 (no PSK)"] --> E["HKDF-Extract → Early Secret"]
    E --> D1["Derive-Secret"]
    ECDHE["Hybrid shared secret (JDK 27)<br/>ML-KEM-768 secret ‖ X25519 a·B = b·A"] --> H["HKDF-Extract → Handshake Secret"]
    D1 --> H
    H --> CHTS["client_handshake_traffic_secret"]
    H --> SHTS["server_handshake_traffic_secret"]
    H --> D2["Derive-Secret"] --> M["HKDF-Extract → Master Secret"]
    M --> CATS["client_application_traffic_secret"]
    M --> SATS["server_application_traffic_secret"]
    CHTS --> KH["key + iv → encrypt Certificate / CertificateVerify / Finished"]
    SHTS --> KH
    CATS --> KA["key + iv → AES-256-GCM for HTTP records"]
    SATS --> KA
    TH["transcript hash (SHA-384)<br/>of all handshake messages"] -.-> CHTS
    TH -.-> CATS
```

Every secret is mixed with the **transcript hash**, so keys are bound to the exact handshake
that produced them — altering any message changes all keys.

<a id="tls-alerts"></a>
### <span style="color:hsl(0,70%,60%)">10.7 TLS alerts and what they mean</span>

| Situation | Alert | What you see |
|---|---|---|
| Client sends no cert to producer | TLS 1.3: `certificate_required` (116) · TLS 1.2: `bad_certificate` (42) | `curl: (56) … tlsv13 alert certificate required` · Java [`SSLHandshakeException`][SSLHandshakeException] → consumer `502` |
| Client cert not signed by the demo CA (e.g. self-signed rogue) | `certificate_unknown` (46), JSSE's alert for any PKIX failure | `curl: (56) … alert certificate unknown` |
| Consumer truststore lacks producer's CA | consumer aborts with `certificate_unknown` (46) | `(certificate_unknown) PKIX path building failed … unable to find valid certification path to requested target` → `502` |
| Host not in SAN | client aborts | `No subject alternative names matching IP address …` / `No name matching … found` |
| Expired cert | `certificate_expired` (45) | [`CertificateExpiredException`][CertificateExpiredException] |
| TLS 1.1 offered | `protocol_version` (70) | `tlsv1 alert protocol version` |
| Tampered record | `bad_record_mac` (20) | connection reset |
| CA-trusted cert, CN not allow-listed | *(no alert — TLS succeeded)* | HTTP `403` |

<a id="authn-vs-authz"></a>
## <span style="color:hsl(120,60%,45%)">11. 🧷 <a name="h-11-authentication-vs-authorization"><img src="images/icons/heading/README/11-authentication-vs-authorization.svg" height="36" align="middle" alt="Authentication vs authorization"></a></span>

mTLS answers **"who are you?"** (authentication). It does **not** answer **"may you do this?"**
(authorization). Any cert signed by the CA passes TLS, so the producer adds two more gates: a CN
allow-list and an OAuth 2.0 token.

```mermaid
sequenceDiagram
    participant X as Caller
    participant T as Tomcat TLS (L4)
    participant F as ClientCertificateFilter (L7)
    participant S as Spring Security (L7, token)
    participant G as GreetingController

    alt no cert / untrusted CA / expired
        X->>T: handshake
        T-->>X: ❌ TLS alert — connection closed, no HTTP
    else trusted cert, CN = service-unknown
        X->>T: handshake ✓
        T->>F: request + X509Certificate[]
        F-->>X: ❌ 403 Forbidden
    else CN = service-consumer, token missing, invalid or without the scope
        X->>T: handshake ✓
        T->>F: request + X509Certificate[]
        F->>S: ✓ CN allow-listed
        S-->>X: ❌ 401 (token missing or invalid) or 403 (scope greetings.read missing)
    else CN = service-consumer, valid token with scope greetings.read
        X->>T: handshake ✓
        T->>F: request + X509Certificate[]
        F->>S: ✓ attribute mtls.client.cn = service-consumer
        S->>G: ✓ token valid, scope greetings.read
        G-->>X: ✅ 200 greeting from DB
    end
```

| Layer | Mechanism | Config | Failure |
|---|---|---|---|
| Authentication (TLS) | Path validation against truststore | `server.ssl.client-auth: need`, truststore | Handshake alert |
| Authorization (HTTP) | CN extracted via [`LdapName`][LdapName] from `jakarta.servlet.request.X509Certificate` | `mtls.allowed-client-cns` | `403` |
| Authentication + authorization (OAuth 2.0) | Keycloak JWT: signature by `kid`, `iss`, `exp`, `aud`; then scope `greetings.read` | `spring.security.oauth2.resourceserver.jwt.*`, `SecurityConfig` | `401` / `403` |

The certificate says which machine connected; the token says which OAuth client is calling and
what it may do. [Section 20](#oauth2) walks through the token side.

<a id="spring-ssl-wiring"></a>
## <span style="color:hsl(30,80%,55%)">12. 🌱 <a name="h-12-how-spring-boot-wires-tls-ssl-bundles-jsse"><img src="images/icons/heading/README/12-how-spring-boot-wires-tls-ssl-bundles-jsse.svg" height="36" align="middle" alt="How Spring Boot wires TLS (SSL bundles → JSSE)"></a></span>

Java's TLS implementation is **JSSE** (`javax.net.ssl`). Spring Boot's **SSL bundles** load the
stores once and hand a ready [`SSLContext`][SSLContext] to both the embedded server and HTTP clients.

```mermaid
flowchart TB
    YML["application.yml<br/>spring.ssl.bundle.jks.&lt;name&gt;"] --> SB["SslBundles registry"]
    SB --> KS["KeyStore (keystore.p12)<br/>+ key.alias"]
    SB --> TS["KeyStore (truststore.p12)"]
    KS --> KMF["KeyManagerFactory → X509KeyManager<br/>chooses our cert · signs CertificateVerify"]
    TS --> TMF["TrustManagerFactory (PKIX) → X509TrustManager<br/>validates peer chain"]
    KMF --> CTX["SSLContext (TLS)"]
    TMF --> CTX
    SB --> OPT["options.enabled-protocols<br/>TLSv1.3, TLSv1.2"]
    CTX --> TOM["Tomcat connector :8443 / :9443<br/>server.ssl.bundle + client-auth"]
    CTX --> HC["JDK HttpClient via JdkHttpClientBuilder<br/>+ HttpClientSettings.ofSslBundle()<br/>→ Feign Http2Client (consumer → producer)"]
    OPT --> TOM
    OPT --> HC
```

Startup of `service-consumer`, which uses the bundle on both sides:

```mermaid
sequenceDiagram
    participant Boot as Spring Boot startup (consumer)
    participant Reg as SslBundles
    participant Tom as Tomcat
    participant FC as ProducerFeignConfiguration<br/>(Feign context of ProducerClient)
    Boot->>Reg: bind spring.ssl.bundle.jks.* → load PKCS12 stores (password → PBKDF2 → decrypt)
    Boot->>Tom: server.ssl.bundle=service-consumer → SSLContext (client-auth none)
    Tom->>Tom: listen https :9443
    Boot->>FC: @EnableFeignClients → build the ProducerClient proxy
    FC->>Reg: getBundle("service-consumer")
    FC->>FC: HttpClientSettings.ofSslBundle(bundle).withConnectTimeout(5s)
    FC->>FC: JdkHttpClientBuilder.build(settings) → JDK HttpClient with SSLContext → Feign Http2Client
```

`service-producer` starts the same way with bundle `service-producer`, `client-auth=need` and port
`:8443`. It creates no Feign client. Spring Cloud OpenFeign itself has no SSL-bundle support, so the
consumer supplies its own [`feign.Client`][Client] ([consumer README](service-consumer/README.md#how-the-consumer-does-mutual-tls)).

| Config | Effect |
|---|---|
| `spring.ssl.bundle.jks.<n>.keystore.location/password/type` | Load identity store |
| `spring.ssl.bundle.jks.<n>.key.alias` | Which PrivateKeyEntry to use |
| `spring.ssl.bundle.jks.<n>.truststore.*` | Load trust anchors |
| `spring.ssl.bundle.jks.<n>.options.enabled-protocols` | Restrict TLS versions |
| `server.ssl.bundle` | Server uses this bundle |
| `server.ssl.client-auth` | `none` / `want` (ask, don't require) / **`need`** (require) |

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

  | Case | `key.alias` Boot read | Result |
  |---|---|---|
  | The YAML as it is | `service-producer` | `SSLContext` built with that key |
  | Same path, alias set to `nope` | `nope` | `Keystore does not contain alias 'nope'` |
  | `key` moved under `keystore:` | `null` | `SSLContext` built, the alias silently ignored |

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

```mermaid
flowchart LR
    subgraph encrypt ["Encrypt (once, by developer)"]
        P1["mtls_s3cret"] --> A1["AES-256-CBC"]
        MK1["master key"] --> K1["PBKDF2-HMAC-SHA512<br/>1000 it."]
        S1["random salt 16 B"] --> K1 --> A1
        IV1["random IV 16 B"] --> A1
        A1 --> OUT["Base64(salt ‖ IV ‖ ciphertext)<br/>→ ENC(NO0t…ZYC)"]
    end
    subgraph decrypt ["Decrypt (every startup)"]
        IN["ENC(NO0t…ZYC)"] --> SPLIT["Base64-decode → 48 B<br/>salt 16 · IV 16 · ct 16"]
        MK2["JASYPT_ENCRYPTOR_PASSWORD"] --> K2["PBKDF2 (same salt)"]
        SPLIT --> K2 --> A2["AES-256-CBC decrypt"]
        SPLIT --> A2 --> PT["mtls_s3cret → HikariCP"]
    end
```

```mermaid
sequenceDiagram
    participant Boot as Spring Boot
    participant J as Jasypt BeanFactoryPostProcessor
    participant Env as Environment
    participant DS as DataSourceProperties / HikariCP
    Boot->>J: before any bean is created
    J->>Env: wrap every PropertySource (EncryptablePropertySourceWrapper)
    DS->>Env: getProperty("spring.datasource.password")
    Env->>Env: detector: starts with "ENC(" ends with ")"?
    Env->>Env: StringEncryptor.decrypt(payload)
    Env-->>DS: "mtls_s3cret" (memory only, cached)
    DS->>DS: open JDBC pool → Flyway → app ready
```

Full details — ciphertext byte layout, salt vs IV, encrypt/decrypt CLI, rotation and
troubleshooting — are in the [producer README](service-producer/README.md#encrypted-db-password).
If `JASYPT_ENCRYPTOR_PASSWORD` is unset **or** wrong, startup aborts with the same
`Failed to bind properties under 'spring.datasource.password'` error; see
[troubleshooting](service-producer/README.md#jasypt-troubleshooting).

| Protects | Doesn't protect |
|---|---|
| Password in git, CI logs, container images, config dumps | Attacker who also has the master key |
| Cheap offline guessing (salt + iterations) | Heap dump of the running JVM |

<a id="jasypt-symmetric"></a>
### <span style="color:hsl(20,80%,58%)">13.1 Is Jasypt symmetric? — Jasypt vs mTLS</span>

**Yes.** Jasypt's two-way mode is password-based encryption (PBE): the same master password
encrypts and decrypts. In this project:

1. A random 16-byte salt and PBKDF2-HMAC-SHA512 (1000 rounds) turn the master password into a
   256-bit AES key.
2. AES-256-CBC with a random 16-byte IV encrypts the DB password.
3. What's stored is `ENC(Base64(salt ‖ IV ‖ ciphertext))`.

Anyone with the master password can decrypt it, which is why it lives in an environment variable
and not in git.

Jasypt also has a one-way mode for hashing passwords. That isn't encryption at all, because it
can't be reversed.

Compared with the mTLS part of this project:

| | Jasypt `ENC(...)` | mTLS |
|---|---|---|
| Keys | One shared secret (the master password) | A key pair per service: private key kept secret, public key in the certificate |
| Crypto | Symmetric only (AES-256-CBC) | Asymmetric (RSA, ECDHE) to prove identity and agree a key, then symmetric (AES-256-GCM) for the data |
| Who can decrypt | Anyone holding the master password | Only the two ends of that connection |

<a id="jasypt-decrypt-locally"></a>
### <span style="color:hsl(80,80%,50%)">13.2 Decrypt a value locally</span>

```bash
java -cp ~/.m2/repository/org/jasypt/jasypt/1.9.3/jasypt-1.9.3.jar \
  org.jasypt.intf.cli.JasyptPBEStringDecryptionCLI \
  input='NO0tYiQShpiblv/VUfihJX9MT1/xeEAuV5taQv2avcJV+qFzwnjquEvz7qIJYZYC' \
  password=mtls-demo-master-key algorithm=PBEWITHHMACSHA512ANDAES_256 \
  ivGeneratorClassName=org.jasypt.iv.RandomIvGenerator keyObtentionIterations=1000
# ----OUTPUT----
# mtls_s3cret
```

- Pass only the text inside `ENC(` … `)`.
- Algorithm, IV generator and iterations must match the ones used to encrypt (`jasypt.encryptor.*`
  in the producer's `application.yml`). Any mismatch fails with [`EncryptionOperationNotPossibleException`][EncryptionOperationNotPossibleException].
- The online Jasypt tools we tried (javainuse, rundevelrun, 8gwifi) can't decrypt this format:
  they assume a different algorithm or don't read the random IV from the value. Decrypt locally,
  and never paste a real master key into a website.
- To encrypt a new value, see the [producer README](service-producer/README.md#encrypt-decrypt-a-value).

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

| Want | Set | Output |
|---|---|---|
| Failed handshakes only | `logging.level.org.apache.tomcat.util.net.NioEndpoint.handshake: debug` (a normal logging level; works in `application.yml`) | One entry per failed handshake: client IP and port, and the [`SSLHandshakeException`][SSLHandshakeException] |
| Short timeline | JVM `-Djavax.net.debug` (empty value) and `logging.level.javax.net.ssl: debug` | One line per handshake step, in the normal log format. The message contents are dropped |
| Full trace (`-Ptls-debug`) | JVM `-Djavax.net.debug=ssl:handshake` | Every handshake message with all its fields, on stderr (not through Logback). About 850 lines per new connection, plus about 5,000 at startup |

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

<a id="glossary"></a>
## <span style="color:hsl(260,60%,65%)">16. 📖 <a name="h-16-glossary"><img src="images/icons/heading/README/16-glossary.svg" height="36" align="middle" alt="Glossary"></a></span>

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

<a id="quick-start"></a>
## <span style="color:hsl(120,60%,45%)">17. 🚀 <a name="h-17-quick-start"><img src="images/icons/heading/README/17-quick-start.svg" height="36" align="middle" alt="Quick start"></a></span>

| Prerequisite | Why |
|---|---|
| JDK 27+ | `maven.compiler.release` is 27 (from super-pom) |
| Maven 3.9+ | Enforced by super-pom |
| `com.org.llm:super-pom:1.2.2` in `~/.m2` | Parent POM; not on Maven Central (section 3) |
| Docker | PostgreSQL and Keycloak via `docker compose`; Testcontainers during the build's tests |
| `curl`, `jq`, OpenSSL, `keytool` (ships with the JDK) | Calling the services; reading token responses; PEM extraction; cert scripts |

```bash
# 1. PostgreSQL 19 on :5434, Keycloak 26.8 on :8180 (HTTP) and :8543 (HTTPS + client certificate);
#    imports realm mtls-demo; ~30 s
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

<a id="maven-commands"></a>
## <span style="color:hsl(30,80%,55%)">18. 🔨 <a name="h-18-maven-commands"><img src="images/icons/heading/README/18-maven-commands.svg" height="36" align="middle" alt="Maven commands"></a></span>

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

```mermaid
flowchart LR
    A["19.1 Import<br/>insomnia-collection.json"] --> B["19.2 Add CA certificate<br/>insomnia-certs/ca.crt"]
    B --> C["19.3 Add client certificates<br/>required for :8443 and :8543<br/>localhost · 127.0.0.1"]
    C --> D["Send requests"]
    B -. "enough for the<br/>consumer folder" .-> D
```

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

| Host (exactly this) | File | Passphrase | Used by folder | Acts as |
|---|---|---|---|---|
| `localhost:8443` | `<repo>/service-consumer/src/main/resources/ssl/service-consumer-keystore.p12` | `changeit` | *mTLS as service-consumer* | `CN=service-consumer`: allowed |
| `127.0.0.1:8443` | `<repo>/service-producer/src/test/resources/ssl/service-unknown-keystore.p12` | `changeit` | *mTLS as service-unknown* | `CN=service-unknown`: trusted CA, not allow-listed |
| `localhost:8543` | `<repo>/service-consumer/src/main/resources/ssl/service-consumer-keystore.p12`, the same file as for `localhost:8443` | `changeit` | *Keycloak — 2.* `service-consumer` token, *Keycloak — 4.* introspection as `service-consumer` | `CN=service-consumer`: logs in with `tls_client_auth`; `consumerToken` is bound to this certificate |

**Use the same file for `localhost:8543` and `localhost:8443`.** Keycloak binds `consumerToken` to
the certificate of the token request, and the producer accepts the token only from that certificate.
The producer's test keystore has `CN=service-consumer` as well, but it is another key pair: a token
fetched with one of them gets `401` when the producer sees the other.

Insomnia picks the client certificate by host, and the producer's certificate is valid for both
`localhost` and `127.0.0.1` (SAN). So one running producer shows both outcomes: allowed via
`localhost`, forbidden via `127.0.0.1`. Insomnia's libcurl uses OpenSSL 3.5, which reads the
committed PKCS#12 stores directly, so client certificates need no PEM conversion.

Check it after adding both:

| Folder → request | Expected |
|---|---|
| *mTLS as service-consumer* → **GET — Greeting (fr)** | `200`, `callerCn` and `callerClientId` = `service-consumer` |
| *mTLS as service-unknown* → **GET — Producer Health** | `200`: health skips the CN check |
| *mTLS as service-unknown* → **GET — Greeting with a valid token (403 Forbidden)** | `403`. This is intended: the certificate is from the trusted CA, but its CN isn't on the producer's allow-list. The valid token doesn't help: the CN check runs first |

For successful greeting calls, use the *mTLS as service-consumer* folder (`localhost:8443`).

<a id="insomnia-folders"></a>
### <span style="color:hsl(165,80%,45%)">19.4 Folders and expected results</span>

| Folder | Host | Client certificate | Token | Shows |
|---|---|---|---|---|
| service-consumer — one-way TLS + bearer token | `localhost:9443` | none needed | `helloToken` | `200` with `callerClientId` and `upstream.callerCn`, upstream `404`, OAuth 2.0 tab, actuator, RFC 9728 metadata |
| service-producer — mTLS as service-consumer + bearer token | `localhost:8443` | `service-consumer-keystore.p12` | `consumerToken`, bound to that certificate | `200`, `404` problem detail, actuator, RFC 9728 metadata |
| service-producer — mTLS as service-unknown | `127.0.0.1:8443` | `service-unknown-keystore.p12` | `consumerToken` | `403` despite a valid token (health `200`, info `403`) |
| service-producer — no client certificate | `localhost:8443` | disable it first | — | TLS alert `certificate_required` |
| OAuth 2.0 — rejected tokens | both | as above | none, wrong `aud`, forged, not certificate-bound | `401` with `WWW-Authenticate` |
| Keycloak — 1. … 5. | `localhost:8180`; `localhost:8543` for `service-consumer` | none (HTTP); the consumer keystore on `:8543` | `adminToken` etc. | discovery, every grant, introspection, revocation, Admin REST API ([20.8](#oauth2-insomnia)) |

<a id="insomnia-troubleshooting"></a>
### <span style="color:hsl(0,70%,60%)">19.5 Troubleshooting</span>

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

To see where a request failed, open the response's **Timeline** tab. For a producer request with
only the CA certificate configured, it shows:

| Timeline line | Meaning |
|---|---|
| `SSL certificate verify ok` | The CA certificate works (19.2 is done) |
| `TLS handshake, Request CERT (13)` | The producer asks for a client certificate |
| `(OUT), TLS handshake, Certificate (11)` with no `(OUT) … CERT verify (15)` after it | No client certificate matched the host, so Insomnia sent an empty one |
| `tlsv13 alert certificate required` | The producer rejected the handshake. Add the client certificates (19.3) |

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

```mermaid
sequenceDiagram
    participant I as Insomnia / curl
    participant K as Keycloak :8180 · :8543
    participant C as service-consumer :9443
    participant P as service-producer :8443

    I->>K: POST /token grant_type=client_credentials (insomnia-client)
    K-->>I: access_token: scope hello.read, aud service-consumer
    I->>C: GET /api/v1/hello/himansu · Authorization: Bearer …
    C->>K: JWKS (first time only, then cached)
    Note over C: key = JWKS[kid] → signature, iss, exp, aud, scope hello.read
    C->>K: POST :8543/token over mTLS, grant_type=client_credentials (service-consumer by its certificate, scope greetings.read)
    K-->>C: access_token: aud service-producer, cnf.x5t#35;S256 = thumbprint of that certificate (cached until ~1 min before expiry)
    C->>P: mTLS handshake · client cert CN=service-consumer
    C->>P: GET /api/v1/greetings/himansu · Authorization: Bearer …
    Note over P: 1. ClientCertificateFilter: CN allow-listed?<br/>2. KidJwtDecoder: token valid? 3. bound to this certificate?<br/>4. scope greetings.read?
    P-->>C: 200 {callerCn: service-consumer, callerClientId: service-consumer}
    C-->>I: 200 {callerClientId: insomnia-client, upstream: {…}}
```

The producer checks, in this order:

| # | Check | Where | Failure |
|---|---|---|---|
| 1 | Client certificate chains to the demo CA | Tomcat, `client-auth: need` | TLS alert, no HTTP response |
| 2 | Certificate CN is allow-listed | `ClientCertificateFilter`, ordered **before** Spring Security | `403` |
| 3 | Bearer token present; signature valid for the key its `kid` names; `iss`; `exp` | `KidJwtDecoder` ([20.6](#oauth2-kid)) | `401` |
| 4 | `aud` contains `service-producer` | `KidJwtDecoder` | `401` |
| 5 | `cnf.x5t#S256` is the SHA-256 thumbprint of the client certificate (RFC 8705) | `CertificateBoundTokenValidator`, run by `KidJwtDecoder` ([20.10](#oauth2-rfc8705)) | `401` |
| 6 | Scope `greetings.read` | `SecurityConfig`: `hasAuthority("SCOPE_greetings.read")` | `403` |

The response names both identities: `callerCn` from the certificate, `callerClientId` from the
token's `azp`. RFC 8705 ties them together: the token carries the thumbprint of the certificate it
was issued to, and the producer accepts it only on a connection made with that certificate. So
Insomnia can't pair the consumer's certificate with its own `greetingsToken` any more: fetched with
a secret, that token isn't bound, and the producer answers `401` ([20.10](#oauth2-rfc8705)).

<a id="oauth2-keycloak"></a>
### <span style="color:hsl(80,80%,50%)">20.2 Keycloak in docker compose</span>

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

There is no volume: `docker compose down` throws Keycloak's data away and the next `up` imports
the realm again. After editing the realm file, run `docker compose up -d --force-recreate keycloak`.

<a id="oauth2-realm"></a>
### <span style="color:hsl(300,70%,60%)">20.3 The `mtls-demo` realm</span>

**Client scopes.** A scope here does two things: it puts its name into the token's `scope` claim,
and its audience mapper puts the API's name into `aud`. So a token can only reach an API whose
scope the client was allowed to request.

| Scope | Adds to the access token | Grants |
|---|---|---|
| `greetings.read` | `scope: greetings.read`, `aud: service-producer` | `GET /api/v1/greetings/**` on the producer |
| `hello.read` | `scope: hello.read`, `aud: service-consumer` | `GET /api/v1/hello/**` on the consumer |
| `basic`, `profile`, `email`, `roles`, `service_account` | `sub`, user claims, roles, `client_id` | Keycloak built-ins, spelled out in the file ([20.9](#oauth2-gotchas)) |
| `kc-admin-api` | `aud: http://localhost:8180/admin/realms/mtls-demo` | Required by the Admin REST API since Keycloak 26.8 |

**Clients.** A *default* scope is always in the token. An *optional* scope is added only when the
token request asks for it with `scope=`.

| Client | Type | Secret | Grants | Default API scope | Optional | Used by |
|---|---|---|---|---|---|---|
| `service-consumer` | confidential, `client-x509` | none: client certificate with subject `O=com.org,CN=service-consumer` (`tls_client_auth`) | client credentials | — | `greetings.read` | the consumer application, to call the producer; tokens bound to the certificate ([20.10](#oauth2-rfc8705)) |
| `insomnia-client` | confidential | `insomnia-client-secret` | client credentials | `hello.read` | `greetings.read` | Insomnia and `curl` |
| `untrusted-client` | confidential | `untrusted-client-secret` | client credentials | — | — | negative tests: its tokens have no API `aud` |
| `service-producer` | confidential, no grant | `service-producer-secret` | — | — | — | token introspection as the producer |
| `mtls-admin` | confidential; service account with `realm-management/realm-admin` | `mtls-admin-secret` | client credentials | `kc-admin-api` | — | Admin REST API without a user password |
| `insomnia-public` | public | — | authorization code (+ PKCE), device, password | `hello.read` | `greetings.read` | user flows; user `demo` / `demo` |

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

| Piece | Class | Does |
|---|---|---|
| Token source | `ProducerClientConfig#producerAuthorizedClientManager` | [`AuthorizedClientServiceOAuth2AuthorizedClientManager`][AuthorizedClientServiceOAuth2AuthorizedClientManager] with the client-credentials provider. Works outside any HTTP request. Keeps the token in the `OAuth2AuthorizedClientService` and fetches a new one when less than 60 s remain |
| Token request | `ProducerClientConfig#mtlsTokenEndpoint` | [`RestClientClientCredentialsTokenResponseClient`][RestClientClientCredentialsTokenResponseClient] on a `RestClient` over the **same SSL bundle as Feign**, so the certificate Keycloak binds the token to is the one the producer sees. `setParametersConverter(new DefaultOAuth2TokenRequestParametersConverter<>())` keeps the default form (`client_id`, no `Authorization` header) and lifts the guard that otherwise refuses `tls_client_auth` ([20.9](#oauth2-gotchas)) |
| Header | `ProducerFeignConfiguration#producerBearerTokenInterceptor` | Feign [`RequestInterceptor`][RequestInterceptor]: adds `Authorization: Bearer <token>` to every producer call, next to the client certificate the SSL bundle already supplies |
| Errors | `UpstreamExceptionHandler` | Keycloak down or the certificate refused → [`OAuth2AuthorizationException`][OAuth2AuthorizationException] → `502` `Could not obtain an access token for service-producer` |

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
    return KidJwtDecoder.forIssuer(issuer, audiences);
}
```

A JWT header names the key that signed it. Keycloak's JWKS lists its public keys by `kid`:

```bash
curl -s $KC/certs | jq -c '.keys[] | {kid, use, alg}'
# {"kid":"_6XW7WPUbOCX2rW9XtW567zxSS1v8KoRAR2R7hDk3aM","use":"sig","alg":"RS256"}    ← the token's kid
# {"kid":"9QeQJT0TNWF_Lxl_1GMjKMO9REmfvJ-OkMH0m3RkH2o","use":"enc","alg":"RSA-OAEP"} ← encryption only
```

```mermaid
flowchart TD
    T["Authorization: Bearer eyJhbGciOiJSUzI1NiIs…"] --> D["JWT.decode — header, not trusted yet<br/>kid, alg"]
    D -->|no kid| X1["401"]
    D --> J["IssuerJwkProvider.get(kid)"]
    J -. "first call" .-> W["GET {issuer}/.well-known/openid-configuration → jwks_uri"]
    J -. "kid not cached" .-> N["GET jwks_uri — at most 10 per minute"]
    J -->|unknown kid · use=enc| X2["401"]
    J --> A["alg → Algorithm: RS256/384/512 or ES256/384/512 only,<br/>matching the key type and the JWK's alg"]
    A -->|none · HS256 · mismatch| X3["401"]
    A --> V["JWTVerifier: signature · iss · exp/nbf ± 60 s · exp present"]
    V -->|fails| X4["401"]
    V --> U{"aud contains<br/>this service?"}
    U -->|no| X5["401 The aud claim is not valid"]
    U -->|yes| S["Spring Jwt · scope → SCOPE_greetings.read"]
    S --> Z["hasAuthority(...) → 200 or 403"]
```

| Concern | How it is handled |
|---|---|
| Key rotation | Keycloak adds a key with a new `kid`. The first token signed with it misses the cache, and jwks-rsa downloads the JWKS again |
| Made-up `kid`s | Each cache miss costs a download, so jwks-rsa's bucket allows 10 per minute. After that, unknown `kid`s fail fast without contacting Keycloak (`unknownKidsDoNotHammerTheJwksEndpoint` lowers the limit to 3 a minute: 30 forged `kid`s cause at most 4 downloads) |
| Algorithm confusion | The algorithm is picked from the **key**, not just the header. `alg: none` and an HS256 token "signed" with the RSA public key are refused before any verification |
| Encryption key | Keycloak's `use: enc` key (RSA-OAEP) is never accepted for signatures |
| Keycloak down | Downloading discovery or the JWKS fails with a plain `JwtException`, not `BadJwtException`. Spring answers `500`: a server problem, not a bad token. Keys already cached keep working |
| Startup | Nothing is downloaded until the first token arrives, so both services start without Keycloak |

`oauth-jwt` has its own unit tests (`KidJwtDecoderTest`, 15 cases, no Docker) against `FakeIssuer`:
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

| Attack | Idea | Why it fails in `KidJwtDecoder` |
|---|---|---|
| Real `kid`, own private key | hope the lookup is the only check | signature check with Keycloak's public key fails |
| `alg: HS256`, HMAC keyed with the RSA **public** key | algorithm confusion: the public key is downloadable | the algorithm follows the **key type**: RSA → RS256/384/512 only |
| `alg: none`, no signature | skip the signature | not accepted |
| `jku` / `x5u` / `jwk` header pointing to the attacker's key | "verify me with this key instead" | ignored: keys only come from the configured issuer's JWKS |
| `kid` of Keycloak's encryption key (`use: enc`) | use a real key meant for something else | rejected, not a signing key |
| Thousands of made-up `kid`s | make the service hammer Keycloak | unknown `kid` → `401`; refetches capped at 10 a minute |

`KidJwtDecoderTest.publishedKidWithWrongPrivateKeyFailsSignatureCheck` is exactly this case.

#### Q&A — How does the producer validate a token without the private key?

**Q: How does the producer validate the JWT offline without the private key? Is the public key enough?**

**A:** Yes, the public key is enough — that's the point of RS256. Keycloak signs with its private
key; anyone with the public key can check the signature but can't make one.

A JWT is `header.payload.signature`, each part base64url-encoded:

| | Keycloak (signs) | Producer (verifies) |
|---|---|---|
| Key | **private** key, never leaves Keycloak | **public** key `n`, `e` from the JWKS |
| Input | the bytes `header.payload` | the same bytes from the token |
| Step 1 | SHA-256 hash | SHA-256 hash |
| Step 2 | padded hash ^ private exponent `d` mod `n` → signature | signature ^ `e` mod `n` → the padded hash Keycloak signed |
| Result | `signature` part of the token | compare the two hashes: equal → valid |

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

"Offline" in this project means:

1. **Once:** on the first token the producer reads `.well-known/openid-configuration`, then the
   JWKS (public keys only), and caches each key by `kid` for 10 hours.
2. **Every request:** all local, no call to Keycloak — `kid` and `alg` from the header, cached key,
   `alg` must fit the key type, signature, then `iss`, `exp` / `nbf` (± 60 s), `aud`; Spring
   Security then checks the scope (`403` if missing).
3. **Only for an unknown `kid`** (Keycloak rotated keys) is the JWKS downloaded again, at most
   10 times a minute.

**Introspection** is the online alternative: POST every token to `/token/introspect` and get
`{"active": true}`. One network call per request and Keycloak must be up, but it notices a token
revoked before expiry. Offline validation doesn't, which is why access tokens here live only 300 s.

#### Q&A — Who provides the `kid` the validator matches?

**Q: So to validate with the public key, the `kid` must match on the consumer side, and Keycloak gives
that `kid`?**

**A:** Mostly. Keycloak provides **both** ends of the match:

| Where | Put there by | Example |
|---|---|---|
| Token header `kid` | Keycloak, when it signs with its active private key | `{"alg":"RS256","kid":"_6XW7WPUbOCX…"}` |
| JWKS entry `kid` | Keycloak, publishing its public keys at `/protocol/openid-connect/certs` | `{"kid":"_6XW7WPUbOCX…","kty":"RSA","alg":"RS256","use":"sig","n":…,"e":…}` |

The validator only matches them; it never chooses a `kid` itself. And the validator is whichever
service **receives** the token:

| Token | Fetched by | Sent to | Validated by |
|---|---|---|---|
| `hello.read` | Insomnia / curl (`insomnia-client`) | service-consumer | **service-consumer** (`aud` = service-consumer) |
| `greetings.read` | **service-consumer** (client credentials) | service-producer | **service-producer** (`aud` = service-producer) |

The consumer validates inbound tokens but just forwards its own outbound token; the producer
validates that one.

The `kid` is a lookup hint, not a security check. It exists because the JWKS holds several keys —
Keycloak publishes an `RS256` / `use: sig` key and an `RSA-OAEP` / `use: enc` key, and during
rotation old and new signing keys side by side. The full check:

1. `kid` present and found in the JWKS (unknown → refetch; still unknown → `401`).
2. That key has `use: sig` and its type fits `alg`.
3. The signature verifies with that public key — **this is what decides**.
4. `iss`, `exp`, `aud`; then the scope (`403`).

<a id="oauth2-status-codes"></a>
### <span style="color:hsl(30,80%,55%)">20.7 Status codes — 401 vs 403</span>

`401` means "no valid token": the `WWW-Authenticate` header says why. `403` means "valid token,
but not allowed" (or, on the producer, an unknown certificate CN).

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

| Folder | Requests |
|---|---|
| 1. Discovery and keys | OpenID configuration, RFC 8414 metadata, UMA 2.0 configuration, JWKS, realm public info |
| 2. Token endpoint: client credentials | `insomnia-client` (default scope · `+greetings.read`), `service-consumer` with mTLS client authentication on `:8543` (and the same form on `:8180`: `401`), `untrusted-client`, invalid scope (`400`), wrong secret (`401`), `mtls-admin` |
| 3. Token endpoint: user flows | authorization code + PKCE (Insomnia's OAuth 2.0 tab, browser login), password grant, refresh token, device authorization + polling, pushed authorization request (PAR) |
| 4. Introspection, userinfo, revocation, logout | introspect as `service-consumer` (mTLS, `:8543`) / `service-producer` / a client outside `aud` (`active: false`), userinfo, revoke, logout |
| 5. Admin REST API | admin token, server info, realms, realm, keys, clients, client by `clientId`, client secret, service-account user, client scopes, session stats, users (list, count, create, find, reset password, sessions, delete), realm roles (list, create, delete), login events, admin events, log out all |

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

<a id="oauth2-rfc8705"></a>
### <span style="color:hsl(140,60%,45%)">20.10 RFC 8705 — mTLS client authentication and certificate-bound tokens</span>

A bearer token works for whoever holds it. Copied from a log line, a proxy or a heap dump, it is as
good as the original until it expires. [RFC 8705][rfc8705] (*OAuth 2.0 Mutual-TLS Client
Authentication and Certificate-Bound Access Tokens*) closes that gap with the certificate the client
already has. `service-consumer` uses both of its parts:

| RFC 8705 | What it means | Here |
|---|---|---|
| §2 mutual-TLS client authentication | The client proves who it is to the token endpoint with its certificate in the TLS handshake, instead of a secret. `tls_client_auth` (§2.1): a CA-issued certificate whose subject is registered for the client. `self_signed_tls_client_auth` (§2.2): a registered self-signed certificate | `tls_client_auth` on Keycloak's HTTPS port `8543`. The Keycloak client is `client-x509` with subject `O=com.org,CN=service-consumer`, issued by the demo CA. `service-consumer` has no secret any more |
| §3 certificate-bound access tokens | The authorization server writes the SHA-256 thumbprint of that certificate into the token, `"cnf": {"x5t#S256": "…"}`. A resource server accepts the token only on a mutual-TLS connection made with the same certificate | Keycloak binds every `service-consumer` token (`tls.client.certificate.bound.access.tokens`). The producer accepts **only** bound tokens and compares the thumbprint with its handshake certificate |

![RFC 8705 in learning-mtls: service-consumer logs in to Keycloak's mTLS token endpoint with its certificate, gets a token bound to it, and calls service-producer with the same certificate; a copied token sent with another certificate gets 401](docs/images/rfc8705-sequence.png)

*Source: [`docs/diagrams/rfc8705-sequence.mmd`](docs/diagrams/rfc8705-sequence.mmd). After editing it,
run [`docs/diagrams/render.sh`](docs/diagrams/render.sh): mermaid-cli through `npx`, with the local Chrome.*

| Step | What happens |
|---|---|
| 1 | The consumer opens TLS to `:8543`. Keycloak asks for a certificate (`KC_HTTPS_CLIENT_AUTH=request`), and the consumer sends its certificate plus `CertificateVerify`, a signature made with its private key. That signature is the proof of possession: a copied certificate can't produce it. Keycloak checks the chain against `keycloak/tls/truststore.p12` |
| 2 | The token request carries `client_id` but no secret and no `Authorization` header: what Spring Security sends for `client-authentication-method: tls_client_auth`. Keycloak compares the certificate's subject and issuer with `x509.subjectdn` and `x509.casubjectdn` (else `401 invalid_client`) and computes `x5t#S256` = base64url(SHA-256(DER certificate)) |
| 3 | The token holds `cnf.x5t#S256`. The consumer caches it until shortly before it expires |
| 4 | The consumer calls the producer over the **same SSL bundle**, so the producer sees the certificate the token is bound to: `ProducerClientConfig` builds the token client from `clients.producer.ssl-bundle`, the bundle Feign uses. Tomcat checks the chain, `ClientCertificateFilter` the CN |
| 5–6 | The request carries the token. `KidJwtDecoder` verifies it with the JWKS key its `kid` names, then `CertificateBoundTokenValidator` hashes the handshake certificate and compares; the scope comes last |
| 7 | `200`, `callerCn` and `callerClientId` both `service-consumer` |
| 8–10 | Someone with a copy of the token and another trusted certificate, even one with `CN=service-consumer`, passes TLS and the CN check, and gets `401`: the thumbprints differ |

**What changed, file by file**

| Where | Change |
|---|---|
| [`docker-compose.yml`](docker-compose.yml) | Second Keycloak listener: host `8543` → HTTPS `8443`, `KC_HTTPS_CLIENT_AUTH=request`, keystore and truststore from `keycloak/tls`, management port kept on HTTP ([20.2](#oauth2-keycloak)) |
| [`keycloak/generate-certs.sh`](keycloak/generate-certs.sh) | Issues Keycloak's server certificate from the demo CA (SAN `localhost`, `keycloak`) and writes the truststore that checks client certificates ([section 4](#certificates)) |
| [`keycloak/realm-mtls-demo.json`](keycloak/realm-mtls-demo.json) | `service-consumer`: `client-x509` authenticator, subject and issuer DN, certificate-bound tokens on, secret removed |
| `service-consumer`: [`application.yml`](service-consumer/src/main/resources/application.yml) | `client-authentication-method: tls_client_auth`, no `client-secret`, `token-uri: ${oauth.mtls-token-uri}` (`OAUTH_MTLS_TOKEN_URI`) |
| `service-consumer`: `ProducerClientConfig` | Token client on a `RestClient` built from the Feign client's SSL bundle ([20.5](#oauth2-client)) |
| `service-consumer`: `SecurityConfig` | Inbound: a bound token must match the caller's certificate. `:9443` asks for none, so bound tokens are refused there and plain ones pass |
| [`oauth-jwt`](oauth-jwt/README.md) | `CertificateBoundTokenValidator`, plus `KidJwtDecoder#setJwtValidator` to run it after signature, `iss`, `exp` and `aud` |
| `service-producer`: `SecurityConfig`, `MtlsProperties` | The validator in required mode (`mtls.require-certificate-bound-tokens: true`); RFC 9728 metadata with `tls_client_certificate_bound_access_tokens: true` |
| [`insomnia-collection.json`](insomnia-collection.json) | `consumerToken` from `:8543` with `tls_client_auth`, used by the producer folder; negative requests for an unbound token and a login without a certificate ([19.3](#insomnia-client-certificates)) |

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
against a fake mTLS token endpoint and checks the certificate, `client_id`, and that no secret is sent.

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
[EncryptionOperationNotPossibleException]: https://github.com/jasypt/jasypt/blob/jasypt-1.9.3/jasypt/src/main/java/org/jasypt/exceptions/EncryptionOperationNotPossibleException.java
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
