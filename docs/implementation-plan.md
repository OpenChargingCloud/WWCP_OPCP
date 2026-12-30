# WWCP OPCP — Implementation Plan

**Target:** A modern C# / .NET 11 implementation of Hubject's **Open Plug&Charge Protocol (OPCP) 1.0.0**
(spec submodule: [libs/OPCP](../libs/OPCP), commit `de066c8`, 2026-04-02), built on
**Vanaheimr Hermod** (HTTP) and **Styx/Illias** (JSON, ids, utilities), tested self-contained with **NUnit**.

---

## 1. Context

OPCP defines the REST interfaces of an ISO 15118 Plug&Charge ecosystem (Hubject's implementation of
VDE-AR-E 2802-100-1). It consists of **six components**, specified as OpenAPI 3.0.0 documents in
`libs/OPCP/OPCP-1.0.0/reference/` plus narrative markdown in `libs/OPCP/OPCP-1.0.0/docs/`:

| # | Component | Spec file | Purpose |
|---|-----------|-----------|---------|
| 1 | **RCP** — Root Certificate Pool | `rcp.v1.json` (v1.1) | Trust store for V2G / OEM / MO / PE root CA certificates |
| 2 | **PCP** — Provisioning Certificate Pool | `pcp.v1.json` | OEM provisioning certificates (+ Sub-CA chain) keyed by PCID |
| 3 | **CPS** — Certificate Provisioning Service | `cps.v1.json` | Signs (or generates + signs) contract data → `CertificateInstallationRes` |
| 4 | **CCP** — Contract Certificate Pool | `ccp.v1.json` | Stores signed contract data; serves the ISO 15118 hot path to CPOs/OEMs |
| 5 | **EST** — V2G PKI enrollment (RFC 7030) | `est.v1.json` | CSR-based leaf certificate issuance + CA chain download |
| 6 | **Webhooks** | `webhooks.v1.json`, `webhook.payload.v1.json` | Event subscription management + HMAC-signed callbacks |
| — | **OAuth2** token endpoint | `accessToken.v1.json` | Client-credentials → 24 h JWT bearer token |

We implement **both sides** of every interface:

* **Typed HTTP clients** — what an OEM / MO / CPO / CPS backend needs to talk to Hubject (or any other OPCP ecosystem).
* **HTTP server APIs** with in-memory stores — a complete, self-contained **reference ecosystem**. This is what
  makes the test suite independent of Hubject, and doubles as the seed of an *open* Plug&Charge pool implementation.

A full digest of the spec (all endpoints, schemas, defects) was produced during analysis; the authoritative
sources remain the files under `libs/OPCP/OPCP-1.0.0/`.

### Non-goals (for now)

* **No ISO 15118 EXI codec in `WWCP_OPCP` itself.** All ISO 15118 payloads in OPCP
  (`certificateInstallationReq/Res`, `signedData`) are opaque base64 blobs on the wire. The library keeps
  them opaque behind a seam (§5.6); the real codec is the separate project `WWCP_OPCP_ISO15118` (Phase 11).
* No persistence backends (in-memory stores behind interfaces first).
* No live Hubject conformance testing in CI (optional `[Explicit]`/category-gated smoke tests only).

---

## 2. Repository & solution layout

```
WWCP_OPCP/
├── WWCP_OPCP.slnx                     # new-style solution: WWCP_OPCP, WWCP_OPCP_Tests,
│                                      #   libs/Hermod/Hermod/Hermod.csproj, libs/Styx/Styx/Styx.csproj
├── WWCP_OPCP.ISO15118.slnx            # the same and the ISO 15118 codec; needs the schemas of ISO
├── LICENSE                            # AGPL-3.0 (house standard for WWCP protocol repos)
├── Contributor License Agreement.txt
├── README.md                          # what OPCP is, layout table, build/test, "Your participation" boilerplate
├── SECURITY.md
├── AGENTS.md                          # orientation, build & test commands, ground rules
├── CLAUDE.md                          # includes AGENTS.md
├── .gitignore
├── libs/                              # existing submodules: OPCP (spec), Hermod, Styx, MetrologicalCBOR.NET (for Styx),
│                                      #   WWCP_ISO15118 (for the codec)
├── docs/
│   └── implementation-plan.md         # this file
├── WWCP_OPCP/                         # main library
├── WWCP_OPCP_Tests/                   # NUnit test project
├── WWCP_OPCP_ISO15118/                # ISO15118ContractDataCodec: EXI and XMLDSig
└── WWCP_OPCP_ISO15118_Tests/          # its tests, against Hubject's examples and WWCP_ISO15118's vehicle
```

### Project settings

**`WWCP_OPCP/WWCP_OPCP.csproj`**

```xml
<TargetFramework>net11.0</TargetFramework>
<LangVersion>preview</LangVersion>
<Nullable>enable</Nullable>
<ImplicitUsings>enable</ImplicitUsings>
<RootNamespace>cloud.charging.open.protocols.opcp</RootNamespace>
<AssemblyName>WWCP_OPCP</AssemblyName>
```

* `<ProjectReference Include="..\libs\Hermod\Hermod\Hermod.csproj" />`
* `<ProjectReference Include="..\libs\Styx\Styx\Styx.csproj" />`
  (Hermod already references Styx as `..\..\Styx\Styx\Styx.csproj` — resolves in this layout, nothing to patch)
* `<PackageReference Include="BouncyCastle.Cryptography" Version="2.7.0" />` (direct use in the PKI layer;
  same version as Hermod/Styx). Newtonsoft.Json 13.0.4 comes transitively — no direct reference needed.

**`WWCP_OPCP_Tests/WWCP_OPCP_Tests.csproj`**

```xml
<IsPackable>false</IsPackable>
<TreatWarningsAsErrors>true</TreatWarningsAsErrors>
```

* NUnit **4.6.1**, NUnit3TestAdapter **6.2.0**, Microsoft.NET.Test.Sdk **18.8.1**,
  NUnit.Analyzers **4.3.0** (`PrivateAssets=all`), `<Using Include="NUnit.Framework" />`
* Test vectors: `<None Include="Vectors\**\*.json" CopyToOutputDirectory="PreserveNewest" />`

### Conventions (house style)

* File header: AGPL header, `Copyright (c) 2026 GraphDefined GmbH`, *"This file is part of WWCP OPCP
  <https://github.com/OpenChargingCloud/WWCP_OPCP>"*.
* One type per file; block-scoped namespaces; usings grouped BCL → third-party → Vanaheimr → cloud.charging.
* Namespace: `cloud.charging.open.protocols.opcp` (lowercase protocol segment; no version suffix —
  OPCP has a single major version, and if a breaking v2 ever appears we split like OCPI did).
  Sub-namespaces stay PascalCase: `.DataStructures.Ids`, `.HTTP`, `.PKI`, `.Tests`.
* Ids as `readonly struct X : IId<X>` (template: `Location_Id` in WWCP_OCPI / `APIKey_Id` in Hermod).
* Closed string vocabularies as **PredefinedStrings** structs (template: OCPP v2.1 `CertificateStatus`),
  not C# enums — the spec's casing is inconsistent, so parsing is case-insensitive where the spec diverges.
  Unlike in the template, an unknown word is read but never registered: it comes from requests, and would
  otherwise stay in memory for good, in a dictionary that is not thread-safe.
* Complex types: class with `[Mandatory]`/`[Optional]` properties, `Parse`/`TryParse(JObject, out T,
  out String? ErrorResponse, CustomJObjectParserDelegate<T>?)`, `ToJSON(CustomJObjectSerializerDelegate<T>?…)`
  over `JSONObject.Create(...)`, `#region Documentation` containing the relevant OpenAPI schema fragment,
  `Clone()`, operators, `Equals`/`GetHashCode`/`ToString`. JSON helpers from Illias
  (`ParseMandatory`/`ParseOptional`…).
* Tests: `Assert.That` constraint style only (no `ClassicAssert`), `[TestFixture]`, abstract `A…Tests`
  base classes for infrastructure.

---

## 3. Main library structure

```
WWCP_OPCP/
├── DataStructures/
│   ├── Ids/                  EMA_Id, PCID, WMI, Provider_Id, EVSE_Id, SECC_Id,
│   │                         RootCertificate_Id, WebhookEndpoint_Id, Trace_Id, Session_Id
│   ├── PredefinedStrings/    RootCertificateType (MO|V2G|OEM|PE), SignatureAlgorithm
│   │                         (secp256r1|secp521r1|ed448), XSD_MsgDefNamespace, WebhookEventType,
│   │                         CA_Type (mo|cpo|oem|cps|veh, optional operator prefix),
│   │                         ISO_Version (ISO15118-2|ISO15118-20), WebhookEndpointStatus, OPCPRole
│   ├── Shared/               OPCPError (errorMessages[] + traceId — the one shared error type that
│   │                         rcp/pcp/ccp $ref from cps.v1.json), PnCCertificate (base64-DER
│   │                         wrapper, BouncyCastle parse → DN, CN, serial, SKI/AKI, validity,
│   │                         SHA-256/SHA-1 fingerprints, PEM export), Metadata
│   ├── RCP/                  RootCertificate (RootCertV2), AddRootCertificateRequest,
│   │                         GetAllRootCertsResponse, GetRootCertResponse, CertificateTrustList (stub)
│   ├── PCP/                  ProvisioningCertificate (request), ProvisioningCertificateData (response),
│   │                         GetProvisioningCertificateResponse
│   ├── CPS/                  ContractData (current flat), ContractSignatureCertChain + legacy
│   │                         contract-data (nested), SignedContractDataRequest/Response,
│   │                         CreateSignedContractDataRequest/Response (deprecated endpoints),
│   │                         GenerateSignedContractDataRequest, CpsSigner, GetAllCpsSignersResponse
│   ├── CCP/                  GetSignedContractDataRequest/Response (CCPResponse → emaidContent[] →
│   │                         messageDef), AddSignedContractDataRequest, ProvideContractDataResponse,
│   │                         LookupContractResponse, ContractInfo (XMLContracts entry, defaultContract)
│   ├── EST/                  (mostly binary — CSR/PKCS#7 types live in PKI/)
│   └── Webhooks/             WebhookEndpointRequest / -UpdateRequest / -Response (tolerant
│                             enabledEvents|events), WebhookEvent envelope, RootEventPayload,
│                             ContractEventPayload (webhook.payload.v1.json)
├── Auth/                     AccessTokenRequest/Response, IAccessTokenProvider
│                             (StaticTokenProvider, ClientCredentialsTokenProvider with expiry-aware
│                             caching + auto-refresh), IAccessTokenValidator, TestTokenIssuer
│                             (hand-rolled HS256 JWS — no extra NuGet), OPCPTokenInfo (roles, WMI
│                             whitelist, provider-id whitelist — Hubject's namespaced claims),
│                             role/rights enforcement helpers per docs/04_authentication.md
├── HTTP/
│   ├── OPCPEndpointConfig    region ∙ stage ∙ domain → base URL (`https://{region}.{stage}.{domain}`);
│   │                         constants for Hubject eu/us × test/qa/prod; fully overridable (specs
│   │                         have empty `servers`)
│   ├── AOPCPHTTPClient       : AHTTPClient — bearer-token injection, OPCPError parsing, traceId
│   │                         propagation, custom-header support, request/response log events
│   ├── AccessTokenClient     POST /oauth/token
│   ├── RCP_HTTPClient, PCP_HTTPClient, CPS_HTTPClient, CCP_HTTPClient,
│   │   EST_HTTPClient, Webhooks_HTTPClient
│   ├── RCP_HTTPAPI, PCP_HTTPAPI, CPS_HTTPAPI, CCP_HTTPAPI, EST_HTTPAPI,
│   │   Webhooks_HTTPAPI      server side, mountable on a shared Hermod HTTPAPI/HTTPServer
│   ├── WebhookReceiver_HTTPAPI   partner-side callback endpoint: HMAC validation (constant-time,
│   │                         accepts X-Hubject-Signature / payload-signature / X-Operator-Signature),
│   │                         raises .NET events per event type
│   ├── WebhookDeliveryService    dispatches ecosystem events to registered endpoints, signs payloads,
│   │                         retry policy (spec: 3 × 1 h on 5xx — intervals configurable for tests)
│   └── OPCPTestEcosystem     composition root: one HTTPServer + all six services + stores + token
│                             issuer + webhook dispatcher + test PKI — the heart of self-contained tests
├── IO/                       OPCPResponse<T> (HTTP metadata + parsed payload | OPCPError),
│                             OPCPHTTPHeaders (broadcast, alwaysReturnEXI, X-Skip-Revocation, …),
│                             content-type registration (application/pkcs10, application/pkcs7-mime,
│                             application/ocsp-request/-response — via Hermod's auto-registering
│                             HTTPContentType.TryParse)
├── PKI/                      see §5.5
└── Stores/                   IRootCertificateStore, IProvisioningCertificateStore, IContractDataStore,
                              ICpsSignerStore, IWebhookEndpointStore + InMemory* implementations,
                              domain-event hooks feeding the WebhookDeliveryService
```

---

## 4. Per-service behavior to implement

The endpoint surface (17 REST operations + EST + webhooks) with the semantics the **server APIs** must
honor and the **clients** must expose:

### RCP (`/v1/root`)
* `GET /rootCerts/{rootCertificateId}` (all roles), `GET /rootCerts?rootType=mo|v2g|oem`
  (filter parses case-insensitively — body enum is `MO|V2G|OEM|PE`), `PUT /rootCerts` (Admin),
  `DELETE /rootCerts/{id}` (Admin, fires events), `GET /ctl` (spec placeholder → types + stub).
* On PUT, the server derives all informative `RootCertV2` fields (DN, CN, serial, AKI base64+hex,
  validity, SHA-256/SHA-1 fingerprints) from the DER via the `Certificate` wrapper.

### PCP (`/v1/oem`)
* `PUT /provCerts` with the documented **validation pipeline in order**: ① PCID's WMI against the
  caller's WMI whitelist → ② shell-model validity (leaf→root all currently valid) → ③ OCSP/CRL status
  of every certificate → ④ chain up to an OEM root present in the RCP. First failure → specific 400.
* Re-PUT same PCID = overwrite; **key-pair change detection** (SPKI comparison) → cascade-delete all
  CCP contracts of that PCID + `mo.prov.cert.updated` event.
* `GET /provCerts/{pcid}` (re-checks OCSP + chain before delivery, `broadcast` header),
  `DELETE /provCerts/{pcid}` (cascades: CCP delete for all EMAIDs of the PCID, revocation hook,
  `mo.prov.cert.deleted`), `GET /provCerts/lookupVehicle/{pcid}` (200 without body / 404).

### CPS (`/v1/cps`, plus the un-prefixed `GET /cps/signer`)
* Current: `PUT /contractData/signed` (→ 201 `SignedContractDataResponse`; stores in CCP **iff** a valid
  `pcid` was supplied), `PUT /generate/signedContractData` (V2G-MO-CA path: CA issues the contract
  certificate itself from EMAID/PCID/validity, signs, stores in CCP; re-call replaces),
  `GET /cps/signer` (signer/V2G-root discovery).
* Deprecated but still operated by Hubject → implement too: `PUT /signedContractData` (sign only) and
  `PUT /forward/signedContractData` (sign + store), with the legacy nested `contract-data` shape
  (chain order: MO Sub-CA2 first, then Sub-CA1).

### CCP (`/v1/ccp`)
* **Hot path** `POST /signedContractData` (CPO): headers `alwaysReturnEXI` (default true) + `broadcast`;
  decodes `certificateInstallationReq` via the pluggable seam (§5.6), validates the vehicle against the
  admitted OEM roots (400 when it fails, Phase 12), selects contract data matching the
  EV's advertised V2G roots; ISO 15118-2 semantics: return exactly **one** item — the default contract;
  **polymorphic 404** (plain `OPCPError` vs. ISO-compliant EXI `CCPResponse` when `alwaysReturnEXI`).
* `PUT /signedContractData` (CPS writes), `DELETE /signedContractData/{emaid}` (MO; `X-Skip-Revocation`
  header; revocation-before-delete rule for operator-issued contract certs),
  `GET /provideSignedContractData/{emaid}/{pcid}` (OEM; optional `sessionID` hex query),
  `POST /signedContractData/{pcid}/{emaid}/default` (default-contract rules: first contract is default;
  deleting the default selects **no** new default + notifies the OEM),
  `GET /lookupContract/{emaid}`, `GET /signedContractData/{pcid}`.

### EST
* `POST /.well-known/est/{ca}/simpleenroll/{iso-version}` — `application/pkcs10` (base64 CSR) in,
  `application/pkcs7-mime; smime-type=certs-only` (base64) out; CA types `mo|cpo|oem|cps|veh` with
  optional operator prefix; CSR **CN rules** enforced: PCID (oem/veh), EMAID (mo), EVSEID/SECCID (cpo).
* `GET /{ca}/cacerts/{iso-version}/{algorithm}/` — chain download per algorithm
  (secp256r1 | secp521r1 | ed448).

### Webhooks
* Management CRUD under `/v1/webhook/endpoints` (secret generation on create; `providerIds`/`wmis`
  scoping in responses; tolerant `enabledEvents`|`events` parsing).
* Delivery: HMAC-SHA256 hex over the **raw body**, `sha256=<hex>` header format, full 16-event catalogue
  (union of `webhooks.v1.json`, payload spec and docs — the spec enum alone is incomplete), retry 3×
  (interval configurable), cascade events wired from RCP/PCP/CCP store operations.

---

## 5. Cross-cutting design

### 5.1 Authentication
* Client side: `ClientCredentialsTokenProvider` calls `AccessTokenClient`, caches the JWT, refreshes
  before `expires_in` (24 h) elapses; `AOPCPHTTPClient` attaches `Authorization: Bearer …` via Hermod's
  `HTTPBearerAuthentication`. A `StaticTokenProvider` covers pre-issued tokens.
* Server side: `IAccessTokenValidator` abstraction. `TestTokenIssuer` issues/validates **hand-rolled
  HS256 JWTs** (base64url + HMACSHA256 — pure BCL, no new dependency) carrying Hubject-style namespaced
  claims: roles, allowed WMIs (OEM scoping), allowed CountryCode+ProviderID prefixes (MO scoping).
* Enforcement per the roles & rights matrix in `docs/04_authentication.md` — including the spec gaps:
  `PUT /v1/cps/contractData/signed` and the whole webhooks API declare no security → we enforce OAuth2
  like everywhere else.

### 5.2 Error handling & results
* One shared `OPCPError` (`errorMessages[]`, `traceId`) — resolves the cross-file `$ref`s.
* Clients return `OPCPResponse<T>`: HTTP status + runtime + traceId + either parsed payload or
  `OPCPError`; the CCP client additionally distinguishes the EXI-shaped 404.

### 5.3 Identifier handling (`docs/05_handling-of-ids.md`)
* `EMA_Id`: tolerant parse (optional separators, case-insensitive), normalized storage (uppercase, no
  separators, 14/15 chars), exposes `CountryCode`, `ProviderId` (first 5 = MO scope), `Instance`,
  optional check digit. Check-digit *computation* (DIN SPEC 91286-style) as optional validation.
* `PCID` (17–18 alnum) exposing `WMI` (first 3 = OEM scope); `EVSE_Id`/`SECC_Id` per the documented
  regexes; `RootCertificate_Id`/`Trace_Id` (UUID); `Session_Id` (hex, ≤ 8 bytes).

### 5.4 Spec-defect decisions (parse leniently, emit strictly)
| Defect | Decision |
|---|---|
| `rootType` casing differs (query `mo` vs body `MO`) | case-insensitive parse, canonical uppercase emit |
| Two ISO 15118-20 namespaces (`…20:2020` EST vs `…20:2022` RCP/webhooks) | both accepted, distinct `XSD_MsgDefNamespace` values |
| `enabledEvents` vs `events` in webhook responses | accept both, emit `enabledEvents` |
| `cpsV2GRootCertificateFingerprint` carries UUID regex (and is swapped with `cpsRootCertificateDN` in `LookupContractResponse`) | validate as 64-hex SHA-256, ignore the spec patterns |
| `RootCertV2.maxProperties: 1` | ignore (schema bug) |
| Webhook signature header name varies (3 names) | accept all three, emit `X-Hubject-Signature` + `payload-signature` |
| CCP 404 polymorphism | branch on payload shape, not status code |
| Legacy `priority` vs `defaultContract` | model `defaultContract`, tolerate `priority` on input |
| PCP rename notices (`subCA1Certificate`→`subCa1Certificate`, `vehicleCertificate`→`provisioningCertificate`) | accept both on parse, emit current spec names |
| AKI dual encoding (base64 vs hex-with-colons) | `PnCCertificate` exposes both |
| `lookupContract`: the roles matrix (`04_authentication.md:40`) opens it to MOs only, `ccp.v1.json` to OEMs and CPOs | open to all three: an MO for its own contracts, an OEM for its own vehicles, a CPO for any |
| EMAID/PCID path patterns write the groups as `\w`, which admits underscores, while the narrative normalization rule is strictly alphanumeric | the stricter rule wins — an underscore is nothing ISO 15118 can carry |
| `sessionID`: the error text says "maximum 8 characters", ISO 15118 has a session identification of up to 8 *bytes* | up to 16 hexadecimal digits, in pairs; anything else is refused with the text of the specification |
| Deleting a contract whose certificate cannot be revoked: "stays in the pool", while deleting its vehicle removes its contracts | a contract deleted by itself stays; with its vehicle it goes, and `OnContractRevocationFailed` says what is left to do |
| `broadcast` forbids forwarding a request to other ecosystems | nothing here forwards any, so the header is accepted and changes nothing |
| The form of `signedData` is only shown (`cps.v1.json`, `SignedContractDataResponse`), and only for ISO 15118-2 | that form for -2: a `V2G_Message` in XML, without a session; for -20 the same idea, a `CertificateInstallationRes` in XML |
| Hubject signs `SignedInfo` in the schema of XMLDSig alone, as ISO 15118 says; cbexigen and what is built upon it use the schema of the message | verify both, sign the former |
| The answer "no contract" of ISO 15118-2 still needs certificates and keys (`ccp.v1.json`, 404) | one zero byte each, exactly as in the example |
| ISO 15118-2 wants `DC=OEM` in a provisioning certificate ([V2G2-894]); the one in Hubject's example of a request (`ccp.v1.json`, `signedContractData`) has no domain component | not required: only the roots of manufacturers are looked at, and what a certificate is for follows from those |
| Lookups may name a V2G root and a generation of ISO 15118 (`ccp.v1.json`), so a contract can have several signatures, but nothing says what filing another one does; `04_contract-certificate-pool.md` only has an update overwrite the certificate | the same contract certificate gains a signature, another one replaces them all; a lookup has one entry for each signature |
| An update "overwrites the existing Contract Certificate with the same EMAID" (`04_contract-certificate-pool.md:36`), but lookups by EMAID may name a generation of ISO 15118 (`ccp.v1.json`), and the generations need certificates on different curves | at most one contract for each generation under an EMAID; a new one overwrites that of its own generation only |
| `xsdMsgDefNamespace` of a lookup has ISO 15118-2 as its default (`ccp.v1.json`) | without it, a list has the contracts of both, each saying which it is, and where only one can be returned, that is ISO 15118-2 if there is one |
| `DELETE /signedContractData/{emaid}` cannot name a generation | the contracts for both go; one that cannot be revoked stays, and does not keep the other |
| `xsdMsgDefNamespace` of a provisioning certificate has ISO 15118-2 as its only value (`pcp.v1.json`), an update "overwrites the existing Provisioning Certificate with the same PCID" (`02_provisioning-certificate-pool.md`), and no operation can say which generation it means; but a vehicle of both generations has a key on each curve | at most one certificate for each generation under a PCID. The curve of the key says which one it is for, whatever was named; only ISO 15118-20 named for a key on secp256r1 is refused. Fetching and looking up take `xsdMsgDefNamespace` as in the contract certificate pool, which is an extension of ours; without it, ISO 15118-2 comes first |
| `DELETE /provCerts/{pcid}` cannot name a generation | the vehicle goes, with its certificates and contracts for both |
| Without a V2G root "the CPS will decide" which one to sign under (`cps.v1.json`, `GenerateSignedContractDataRequest`), and the operator is not told which it was | all of them, since the operator has no way to add another one later |
| ISO 15118-2 has the certificate validated "including the chain from the same field", but the field holds one certificate | the authorities above it come from the provisioning certificate pool |

### 5.5 PKI / crypto layer (BouncyCastle where .NET can't)
Reused from **Hermod `PKI/PKIFactory`** (already BC 2.7.0-based): EC/Ed448 key generation, root/intermediate
CA creation, **CSR signing**, chain validation (`ChainReport`), BC↔.NET certificate conversion, PEM export.

New in `WWCP_OPCP/PKI/` (all BouncyCastle — .NET has no public API for these):
* **`CSRBuilder`** — PKCS#10 creation (Hermod could only *sign* CSRs when this was written) with CN rules per CA type.
* **`V2GLeafProfile`** — issues leaf certificates with the domain component and the key usages of
  their kind, which Hermod's factory has no way to ask for.
* **`Pkcs7CertificateContainer`** — certs-only CMS/PKCS#7 encode + decode (`CmsSignedData[Generator]`) for EST.
* **`OCSPClient` + `OCSPResponder_HTTPAPI`** — RFC 6960 request/response over `Org.BouncyCastle.Ocsp`,
  responder mounted as a Hermod API so the PCP validation pipeline is testable end-to-end (spec: OCSP
  is unauthenticated). CRL generation (`X509V2CrlGenerator`) + checking as the alternative path.
* **`PnCTestPKI`** — builds the complete ecosystem PKI in-process, per algorithm
  (`[TestCase]` over secp256r1 / secp521r1 / ed448): V2G Root → {CPO, CPS, MO} Sub-CA1 → Sub-CA2 →
  leaf (SECC / CPS signer / contract), OEM Root → OEM Sub-CAs → provisioning cert (PCID as CN),
  MO Root (own-PKI variant) → contract cert (EMAID as CN); plus "evil" variants for negative tests
  (expired, wrong CN, untrusted root, revoked) — conceptually mirroring `WWCP_ISO15118_PKIBuilder`,
  but standalone.
* **`ContractKeyCrypto`** — contract key pair generation, ECDH with the OEM provisioning certificate's
  public key, `contractSignatureEncryptedPrivateKey` encrypt/decrypt and `dHpublickey` handling per
  ISO 15118-2 semantics (AES-128-CBC session key, 48 bytes) for secp256r1 and ISO 15118-20 semantics
  (AES-256-GCM, 94 bytes) for secp521r1, so CPS→CCP→OEM round trips are cryptographically real even
  without EXI.
* **`WebhookSignature`** — HMAC-SHA256 (pure BCL: `HMACSHA256` + constant-time compare).
* **Chain validation policy** — shell model validity, CN↔identifier match, root membership in RCP store.

### 5.6 ISO 15118 seams (keeping the EXI dependency out)
* `IContractDataCodec` is the one seam in the CCP and CPS pipeline.
* Its default, `TestContractDataCodec`, uses a documented JSON container with a real ECDSA signature by
  the CPS signer certificate — cryptographically verifiable in tests, explicitly **not** ISO 15118 wire
  format.
* `ISO15118ContractDataCodec` in `WWCP_OPCP_ISO15118` is the real one, over `WWCP_ISO15118` (Phase 11).

---

## 6. Testing strategy (NUnit, self-contained)

Test project layout mirrors the library; abstract base `AOPCPTests` boots an `OPCPTestEcosystem`
(one Hermod `HTTPServer` on a **random loopback port** via `IPPort.Zero`, all six service APIs, fresh
`PnCTestPKI`, `TestTokenIssuer`, webhook dispatcher with second-scale retry intervals) in
`[OneTimeSetUp]`, tears it down in `[OneTimeTearDown]` — the pattern of Hermod's `AHTTPServerTests`
and OCPI's `ANodeTests`.

1. **Data-structure unit tests** — id parsing/normalization against every regex and tolerated form in
   `docs/05_handling-of-ids.md`; JSON round-trips (`ToJSON` → `TryParse` → equality) for every type;
   **golden vectors extracted from the spec examples** (`libs/OPCP/OPCP-1.0.0/reference/*.json`) stored
   under `Vectors/` with source attribution (spec is CC BY-SA 4.0); all lenient-parse cases from §5.4.
2. **Crypto unit tests** — `PnCTestPKI` build + `ChainReport` validation (good + every evil variant),
   CSR build→sign round trip, PKCS#7 encode/decode, OCSP request/response round trip (good/revoked/unknown),
   CRL, `ContractKeyCrypto` encrypt→decrypt round trip, webhook HMAC vectors (incl. the Go/Java example
   values from `docs/components/06_webhook-service.md`).
3. **Auth tests** — token endpoint round trip, expiry-aware caching/refresh, 401 on bad/expired token,
   403 on wrong role, WMI scoping (OEM may only touch own WMI), provider scoping (MO/EMAID).
4. **Per-service client↔server round trips** — for each of the 6 services: every operation, happy path +
   documented error paths (400 validation messages, 404, polymorphic EXI-404, custom headers
   `broadcast`/`alwaysReturnEXI`/`X-Skip-Revocation`, overwrite semantics, cascade effects on stores).
5. **End-to-end lifecycle test** — the full Plug&Charge story in one fixture:
   admin uploads roots → OEM enrolls via EST → OEM publishes provisioning cert to PCP (pipeline incl.
   OCSP passes) → MO looks up vehicle, fetches prov cert → CPS signs contract data (own-PKI path *and*
   generate path) → CCP stores it → CPO fetches via `certificateInstallationReq` → OEM fetches via
   `provideSignedContractData` and **decrypts the contract private key** → default-contract switch →
   PCP delete cascades CCP delete + revocation → the `WebhookReceiver_HTTPAPI` observed and
   HMAC-verified the exact expected event sequence.
6. **Optional live smoke tests** — category `LiveHubject`, `[Explicit]`, credentials from environment
   variables, excluded by default (like Hermod's `LiveDNS` filter).

CI (optional, mirroring `libs/Hermod/.github/workflows/ci.yml`): `dotnet test WWCP_OPCP_Tests` on
Windows + Linux + macOS, `--filter "TestCategory!=LiveHubject"`. Note: existing WWCP protocol repos ship
no CI — include it only if wanted.

---

## 7. Implementation phases

Each phase ends with a green `dotnet build WWCP_OPCP.slnx` + `dotnet test`.

| Phase | Content | Key deliverables |
|---|---|---|
| **0 — Scaffolding** | Repo files, `.slnx`, both `.csproj`s, header template, README/CLAUDE.md/LICENSE/.gitignore | solution builds, one placeholder test runs |
| **1 — Core** | Ids, PredefinedStrings, `OPCPError`, `Certificate` wrapper, `OPCPEndpointConfig`, `OPCPResponse<T>`, content-type registration; Auth: token client/provider/issuer/validator | unit tests layer 1 (ids/JSON) + 3 (auth) |
| **2 — RCP vertical slice** | RCP types, `RCP_HTTPClient`, `RCP_HTTPAPI`, `InMemoryRootCertificateStore` | establishes the pattern for all services; round-trip tests |
| **3 — PKI foundation** | `PnCTestPKI`, chain validation policy, `CSRBuilder`, OCSP client + responder, CRL | crypto test layer green; prerequisite for PCP |
| **4 — PCP** | Types, client, API with 4-step validation pipeline, overwrite/key-change/delete cascades (events as internal hooks first) | PCP round trips incl. OCSP-driven rejections |
| **5 — CPS + CCP** | Contract data types (current + legacy), `ContractKeyCrypto`, signer/decoder seams, CPS API (all 5 ops), CCP API (all 7 ops), default-contract semantics, polymorphic 404 | the contract-data core works end-to-end in-process |
| **6 — EST** | `Pkcs7CertificateContainer`, EST client + API, CN rules per CA | enroll → issued chain validates against test PKI |
| **7 — Webhooks** | Management CRUD, `WebhookDeliveryService` (HMAC, retries), `WebhookReceiver_HTTPAPI`, wire all cascade events from RCP/PCP/CCP | event sequences observable + verified in tests |
| **8 — E2E & polish** | Full lifecycle test, client loggers (`*_HTTPClientLogger`), README/docs, optional CI, optional `LiveHubject` smoke tests | complete self-contained test suite |

---

## 8. Verification

```bash
dotnet build WWCP_OPCP.slnx
```

```bash
dotnet test WWCP_OPCP_Tests --filter "TestCategory!=LiveHubject"
```

The suite is fully self-contained: loopback HTTP on random ports, generated PKI, no network, no Hubject
account needed. Optional: run the `LiveHubject` category against `plugncharge-test.hubject.com` with
`OPCP_CLIENT_ID`/`OPCP_CLIENT_SECRET` environment variables.

---

## 8a. Progress

**Phase 0 — done.** Repository, solution and both projects; `OPCPSpecification` recording the
implemented revision, guarded by `SpecificationDriftTests` reading the submodule on every run.

**Phase 1 — done**, with three adjustments made while building it:

* **Identifiers built:** `EMA_Id`, `PCID`, `WMI`, `Provider_Id`, `RootCertificate_Id`, `Trace_Id`.
  `EVSE_Id` and `SECC_Id` moved to phase 6 and `Session_Id` to phase 5 — each is used by exactly one
  service, and their grammars are better pinned down beside the operation that validates them than
  guessed at now (`Session_Id` in particular: the specification says only "HEX" and its error text
  "maximum 8" does not say whether that counts bytes or characters).
* **`Certificate` renamed to `PnCCertificate`.** Illias already publishes a static
  `org.GraphDefined.Vanaheimr.Illias.Certificate`; a second type of that name would be ambiguous
  for any consumer importing both namespaces.
* **The token layer is complete except its HTTP fetch.** `ClientCredentialsTokenProvider` owns the
  caching and renewal — the part worth testing on its own — and takes *how* to obtain a token as a
  delegate. `AccessTokenClient` and the `AOPCPHTTPClient` base class it needs are built in phase 2
  alongside the RCP slice, where they get their first real endpoint to talk to rather than being
  written against nothing.

Certificates are parsed through BouncyCastle rather than `X509Certificate2` throughout: OPCP admits
Ed448, and whether a platform certificate store loads one is a platform question this library should
not be asking.

**Phase 2 — done.** The HTTP layer and the Root Certificate Pool, both ends, over a real socket.

* `AOPCPHTTPClient` and `AOPCPHTTPAPI` carry everything the six services share: bearer tokens, the
  JSON request pipeline, the specification's error shape, role enforcement. `RCP_HTTPClient` and
  `RCP_HTTPAPI` are the first pair built on them and the template for the rest.
* `AccessToken_HTTPAPI` was added beyond the plan. Without it the ecosystem could verify a token but
  not issue one, so `AccessTokenClient` — built here after being deferred from phase 1 — had nothing
  to talk to. The ecosystem now authenticates end to end in-process.
* **`RootCertificate` stores only what is not in the certificate**: the pool's identification, the
  trust domain, and a few pointers the operator was handed. The distinguished name, common name,
  organization, serial, both key-identifier encodings, validity, both fingerprints and the curve are
  all derived, so no entry can describe itself incorrectly.
* Four undocumented Hermod behaviours around mounting an API are recorded in `AGENTS.md` — one API
  per path, mount paths ending in a slash, routes relative to the mount, named path parameters.
  `AOPCPHTTPAPI` absorbs all four.
* The client reads OAuth2's `{error, error_description}` as well as the OPCP error shape: the token
  endpoint is an OAuth2 endpoint before it is an OPCP one.

**Phase 3 — done**, except CRLs.

* `PnCTestPKI` builds all three hierarchies ISO 15118 needs — a V2G root over the charging
  infrastructure, contract signing and operators without a PKI of their own; an OEM root over what a
  vehicle is born with; and a root for an operator that brings its own — each Root → Sub-CA 1 →
  Sub-CA 2 → leaf, on any of the three curves. Plus a fourth root nobody trusts, for testing what
  happens when a certificate chains somewhere unexpected.
* `PnCChainValidator` implements the shell model, the trust-anchor check and the ISO 15118 rule that
  a leaf's common name *is* the identifier. It walks the path with BouncyCastle rather than the
  platform's chain engine, for the Ed448 reason and because certificates arrive in request bodies
  rather than in a certificate store. A matching issuer name is checked first as a cheap filter, but
  only the signature decides.
* `OCSPResponder`, `OCSPClient` and `OCSP_HTTPAPI` are RFC 6960, unauthenticated as the specification
  requires. Everything that can go wrong — unreachable responder, unsigned answer, outdated answer,
  answer about a different certificate — comes back as **Unknown, never as Good**. What to do about not knowing is
  the caller's decision; the pools refuse.
* `CSRBuilder` creates PKCS#10 requests, which Hermod cannot: it can only sign them.
* **CRLs are deferred.** OCSP covers what phase 4's validation pipeline needs, and the specification
  treats revocation lists as the alternative path ("if applicable"). They belong with whichever phase
  first meets a deployment that publishes one.

Two things about Hermod's certificate factory, learned by having tests fail on them: a certificate is
clamped to its issuer's validity (asking for a thirty-year leaf under a ten-year sub-CA gives a
ten-year leaf), and certificates are issued starting slightly in the past, so that a verifier whose
clock runs behind does not reject one that was just issued.

**Phase 4 — done.** The Provisioning Certificate Pool, both ends, with the validation the
specification prescribes.

* **The request says nothing about which vehicle.** The PUT body has no PCID field, because in
  ISO 15118 the PCID *is* the common name of the provisioning certificate. The pool reads it from the
  certificate rather than being told it, so the two can never disagree.
* **The four checks run in a different order than the specification lists them**, deliberately: the
  chain is validated first, then revocation along the path it established. This costs nothing and
  gains two things — a certificate that chains nowhere is refused for *that* rather than for an
  unanswerable revocation question, and each certificate can be asked about at its actual issuer,
  which is how RFC 6960 identifies one and impossible to get right before the path is known.
* **Not knowing is not the same as good.** A revocation check that could not be made refuses the
  publication rather than waving it through.
* Revocation is re-checked when a certificate is *handed out*, not only when it is published: an
  operator about to write a contract must not be given a certificate that stopped being usable in
  between.
* The delete and key-change cascades are internal events (`OnProvisioningCertificateDeleted`,
  `OnVehicleKeyChanged`) that phase 5's contract certificate pool will subscribe to.
* **The trust anchor does not travel.** The pool publishes what it worked out about the root — its
  distinguished name, serial and key identifier — and not the root itself, because the recipient is
  supposed to already have that from the root certificate pool. So those fields are derived
  server-side and read as plain values client-side.
* A test ecosystem needs **one OCSP responder per issuing authority**, not one per hierarchy: a
  responder signs as the CA it answers for, and an asker verifies against that CA.

**Phase 5 — done: contract data, the Contract Certificate Pool and the Certificate Provisioning
Service.**

* `ContractData` reads and writes both shapes the specification carries: the current flat one and
  the nested `contractSignatureCertChain` the two deprecated operations still take.
* `ContractKeyCrypto` wraps a contract's private key against the vehicle's provisioning certificate
  by ephemeral ECDH, so the key crosses a charging station that cannot read it. **The shape is
  ISO 15118's — ephemeral ECDH, AES-128-CBC, a 16-byte IV in front — and the derivation of the
  session key from the agreed secret is this library's own.** *Phase 10 replaced it with ISO's.*
* **`IContractDataCodec` is the seam.** OPCP moves three ISO 15118 structures it never opens - the
  request a car makes, the response that goes back, and the signed contract data in between.
  `TestContractDataCodec` implements the seam with a container that is cryptographically real
  (genuine ECDSA, verified) and deliberately not the ISO wire format; every structure it makes says
  so in a `_format` property. Implementing this interface over WWCP_ISO15118 is the whole of what
  real EXI support would require.
* The **polymorphic 404** works as the specification intends: no contract yields HTTP 404 whose body
  is nevertheless a valid ISO response, because the charging station relaying it speaks ISO 15118
  and not HTTP. `alwaysReturnEXI: false` gets the plain refusal instead.
* **Default-contract rules**: the first contract filed for a vehicle is its default; deleting the
  default promotes nothing and raises `OnDefaultContractLost`, because choosing what a car charges
  under is not the pool's decision.
* The phase 4 cascades have their receiver: `CCP_HTTPAPI.AttachTo(pcp)` drops a vehicle's contracts
  when its provisioning certificate is depublished or its key changes.
* **The specification's CCP paths are ambiguous as a route tree**: `signedContractData/{emaid}`
  (DELETE), `signedContractData/{pcid}` (GET) and `signedContractData/{pcid}/{emaid}/default` (POST)
  put two different parameter names at one segment. They share one name internally and each handler
  reads it as what its own operation means; the wire paths are unchanged.

The Certificate Provisioning Service, the other half of this phase:

* **Signing joined the seam.** `IContractDataCodec.SignContractData` is the one method on it that
  produces an ISO 15118 structure rather than reading one, and it is the reason the pool accepts
  anything at all - the pool takes contract data only from a signer it trusts, and a vehicle
  verifies that same signature before installing the contract.
* **One request type for the current operation and both deprecated ones.** They carry the same
  fields and differ in which they insist on and in whether the contract data is nested; each
  handler enforces its own requirements. The PCID decides what *happens* to the result rather than
  what it looks like: with one, the signed contract is also filed in the contract certificate pool;
  without one, the operator files it itself.
* **`generate` is the only place where all three pools meet.** The vehicle comes from the
  provisioning certificate pool, the contract certificate is issued under the V2G mobility operator
  authority, its private key is wrapped against the key in the car's own certificate, the signature
  is anchored in a root from the root certificate pool, and the result goes into the contract
  certificate pool - from where that car collects it the next time it plugs in.
* **The certificate factory takes a lifetime, not a window.** A generated contract certificate
  therefore expires with the contract but *starts* at issuance rather than at `contractBegins`. `ContractCertificateIssuerDelegate` is the seam for a
  deployment that has to honour an exact window - which is what one signing in an HSM would supply
  anyway; `CPS_HTTPAPI.IssuedBy(ca)` is the default for everyone else.
* **The service checks the chain it is asked to sign**, against MO and V2G anchors from the root
  certificate pool, when it is given one. Optional in the same sense as the provisioning pool's
  revocation check: an escape hatch for a development ecosystem and a hole anywhere else, because a
  signature from this service is the whole reason a contract is later believed.
* **`GET /cps/signer` really is un-prefixed** where everything else is under `/v1/cps`. Since routes
  are relative to a mount and cannot reach above it, the discovery gets a second mount of its own -
  and is served at `/v1/cps/signer` too, because a caller that assumes the prefix is not wrong.
* The published signer description **has nowhere to put a private key**, which is why the store
  holds `IssuedCertificate` and the wire type is derived from it on the way out. Its schema and its
  own example disagree about three field names (`cpsRootCertificateId`, `cpsCa1Certificate`,
  `cpsCa2Certificate` against `cpsV2GRootCertificateFingerprint`, `cpsSubCa1Certificate`,
  `cpsSubCa2Certificate`); all six are read, the schema's three are written.
* **Naming a root the service cannot sign under is refused rather than quietly answered**: an
  operator that names one is saying which of its cars have to be able to verify the result, and
  signing under another root would produce contract data those cars reject.
* The rights matrix is enforced where the interface document is silent: `contractData/signed`
  declares no security at all, and the matrix beside it gives it to operators with their own PKI.
  The two paths stay separate - an operator without a PKI of its own cannot use the signing path,
  and one with a PKI cannot use the generating path.

**Phase 6 — done: the enrollment service, and the certificates everything else is made of.**

* **`EVSE_Id` and `SECC_Id`** per the two ABNFs the identifier document gives, kept exactly as
  given like every identifier that has to match a certificate subject. Both separators are read
  (`*` as the enrollment interface writes them, `-` as the SECCID example does) and so is none at
  all; the underscore its `\w` groups would admit is not, per §5.4. A SECCID's **check digit is
  only read where a separator announces it** - without one, nothing distinguishes it from the last
  character of the controller identification, and guessing would silently shorten it.
* **`CA_Id` keeps both halves** of what the interface document's pattern allows: one of five
  authority kinds, optionally prefixed with the operator running it. Dropping the prefix would
  send an enrollment to the wrong authority; dropping the kind would lose what was asked for.
* **The common-name rules are the point of the whole service.** Nothing in a certificate says what
  it is for except its common name - the provisioning pool reads a vehicle out of one, the contract
  pool a contract, a car a charging station. So `cpo` takes an EVSEID or a SECCID, `mo` an EMAID,
  `oem` and `veh` a PCID, and `cps` anything, which is the one authority the specification states
  no rule for. A malformed name is the caller's mistake and gets a 400; a well-formed name
  belonging to somebody else gets a 403.
* **Authority-by-authority authorization**, from the rights matrix rather than from the interface
  document - which lists its four roles once for the whole operation and so cannot say that a
  charge point operator has no business at the vehicle manufacturers' authority.
* **PKCS#7, and the order that is not there.** The certificates travel in an ASN.1 SET OF, and DER
  requires the members of a set to be sorted by their own encoding - so the leaf-first order an
  enrollment answer is written in is *gone* by the time it is read. Rather than reach for a looser
  encoding, `Pkcs7CertificateContainer` reconstructs the chain the way a verifier would: the
  certificate nothing else in the set was issued by is the leaf, and each one after it issued the
  one before.
* **Enrollment hands back the leaf and the authorities; distribution hands back the root as well.**
  The first follows the same rule as the rest of OPCP - the trust anchor does not travel, because
  the recipient is supposed to have it from the root certificate pool. The second is the operation
  whose whole point is to hand over an anchor, and RFC 7030 §4.1.3 says so.
* **Two mounts again, for the same reason as the provisioning service's signer discovery.** The
  interface document puts CA distribution at `/{ca}/cacerts/{iso-version}/{algorithm}/` - at the
  root, with no prefix of any kind - while RFC 7030, which the same document calls itself fully
  compliant with, puts it under `/.well-known/est`. Both are served. Mounting an API at the root
  turns out to be safe: the server prefers the most specific mount and only falls back to the root
  one when no deeper mount matches.
* **One hierarchy per curve**, as a real V2G PKI has: the store is keyed by authority *and*
  algorithm, enrollment picks the hierarchy matching the key in the request, and asking for a curve
  the service does not operate gets a plain 404 rather than a chain a vehicle could not verify.
* The media type carries `smime-type=certs-only` as RFC 7030 spells it, written as a header rather
  than through `HTTPContentType`, which models only a charset parameter.

**Phase 7 — done: the webhook service, and the news the rest of the ecosystem now carries.**

* **Sixteen events, because the specification names them in three places and never the same list
  twice.** The management interface enumerates fourteen; the narrative documentation adds
  `root.cert.revoked` and `mo.prov.cert.factory.reset`; the payload document carries the second of
  those while omitting the `mo.prov.cert.updated.factory.reset` the other two list - and which the
  documentation marks deprecated in the same table. All sixteen are registered, and an event that
  arrives after this library was written registers itself.
* **The scoping fields are the security model.** An endpoint's `providerIds` and `wmis` come from
  the token that registered it, never from the registration, and the delivery service holds to them
  - otherwise a subscription would be a way of watching somebody else's cars. Reading somebody
  else's endpoint answers 404 rather than 403: which identifications exist is not something to be
  learned by asking for them one at a time.
* **The signature is over the raw body**, HMAC-SHA256 as lowercase hexadecimal, compared in
  constant time as the documentation asks. It goes out under both names the specification requires
  - `X-Hubject-Signature: sha256=…` and the bare `payload-signature` - and the receiver reads all
  three, including the `X-Operator-Signature` that the same documentation's validation section and
  both of its worked code examples use.
* **A receiver that has no secret refuses everything**, and checks the signature before it parses
  the body. An unsigned delivery is not a malformed event; it is an event from somebody who cannot
  prove they are the ecosystem.
* **Retry on the partner's failure, not on the partner's refusal.** A 5xx means the partner meant
  to take it and could not, so it is tried again - three times an hour apart, per the
  documentation. A 4xx means it looked at it and said no.
* **Delivery is fire-and-forget from the ecosystem's own operations.** An HTTP request that deleted
  a certificate must not still be open when the last partner finally answers, so the pools raise
  events and return. The in-flight count is raised *before* the background task starts, so anything
  that returns after raising an event can rely on `WhenIdle` actually waiting for the delivery.
* **The pools grew the events they were missing**: the root pool now says when an anchor arrives or
  leaves, and the contract pool when a contract is filed, replaced, deleted, or finally collected by
  the car it was written for. A root that leaves while still valid was withdrawn; one that leaves
  expired simply ran out - the pool has one operation and the specification has two words for it.
* **`WebhookReceiver_HTTPAPI` is part of the library, not the tests.** A partner should not have to
  work the signature check out from a Go snippet and a Java snippet that disagree about which header
  to read.

**Phase 8 — done: the whole story in one test, and what a log file is allowed to contain.**

* **`PlugAndChargeLifecycleTests` runs the lifecycle through all six services at once**, which is
  the only thing that tests they are the same ecosystem: three roots admitted, a vehicle certificate
  enrolled through EST and published to the PCP, both of the provisioning service's paths, a car
  plugging in, the manufacturer collecting the same contract and decrypting its private key with the
  key generated before any of it started, a default-contract switch, and a car that is sold - with a
  partner backend having heard and verified every step.
* **It found the gap the per-service tests could not.** The provisioning service files contracts
  straight into the pool's store rather than through the pool's own interface, so nothing announced
  them: `oem.contract.created` never fired for the path that produces most contracts. The service
  now announces what it filed, and the pool announces each contract it drops when a vehicle is
  depublished - a mobility operator needs to hear about *its contract*, not about a vehicle it may
  know nothing else about.
* **One `OPCPClientLogger` for all six services**, rather than six near-identical logger classes:
  they differ in their paths and payloads and in nothing a log line cares about. What it leaves out
  is the point - every request carries a bearer token, the token endpoint's traffic carries the
  credential that mints them, and a webhook registration answers with a signing secret. Each of
  those in a log file is a whole credential, so they are elided by name before anything is written
  and bodies stay out unless a deployment asks for them.
* **Live smoke tests** (`[Category("LiveHubject")]`, `[Explicit]`, credentials from the environment)
  check the one thing an in-process ecosystem cannot: that certificates from somebody else's PKI
  parse here, and that what a real service publishes is a chain that validates. Reads only.
* **A CI gate on the same two legs as Hermod and Styx** - windows-latest and a `debian:13` container
  on an Ubuntu runner - with the same concurrency rules and the same TRX artifacts, so a red night
  in one of the three repositories is directly comparable with the other two. Two things differ,
  both because of the submodules: `git` is installed *before* the checkout, since without it
  `actions/checkout` falls back to a source tarball that has no submodules at all; and the SSH URLs
  three of them are pinned by are rewritten to HTTPS for the runner rather than in `.gitmodules`, so
  that a developer's own clone keeps pushing the way it always has. Unlike the Hermod gate, this one
  pins what it builds against - which is also what makes `SpecificationDriftTests` mean something.

**Phase 9 — done: the gaps a review found.** Each has a test that fails without its fix.

* **A role is not a scope.** The contract pool checked that a caller was *a* manufacturer, not whose:
  any OEM could list, collect and re-prioritize the contracts of anybody's car. Everything about one
  vehicle now asks for its WMI, and `lookupContract` for the provider or the WMI.
* **A valid signature is not a trusted one.** The pool verified the signature under whatever
  certificate came with it. `IContractDataCodec.TryReadSigner` now hands that certificate and its
  sub-CAs over, and the pool validates them against the admitted V2G roots - which is why the root
  store is a mandatory constructor argument. The recorded CPS root is the one that was found, not the
  one the request names. That any leaf under a V2G root passed was
  left open here and closed in phase 10.
* **An EMAID belongs to one car, and the store is what enforces it**, atomically. Checking first and
  writing afterwards was a race, and one of the two callers did not check at all.
* **An endpoint without a scope hears about trust anchors and nothing else.** Empty used to mean
  everything. Vehicle events that name no contract still reach every mobility operator that has a
  scope; narrowing them to those with a contract for that car would need the pool to say who had one.
* **Webhooks go over HTTPS to addresses on the internet.** The URL is the partner's choice and the
  connection is made from inside the operator's network. The name is looked up, checked, and the
  connection made to that very address, so the answer cannot change in between.
* **The chain validator honours path length and key usage**; without the former, whoever holds the
  lowest sub-CA's key could grow authorities of their own under it.
* **OCSP answers have to be recent and made for the question**: a nonce, and the validity period for
  responders that send none. Responders an authority delegated to are accepted, which real PKIs need -
  if that authority issued their certificate, and issued it for signing OCSP answers.

**Phase 10 — done: what the same review found not to work.**

* **Only a provisioning service signs contracts.** The pool and the CPS itself ask for `DC=CPS` in the
  signing certificate. Below the V2G root there are also all the charging stations, and the contracts
  of every operator without a PKI of its own.
* **`V2GLeafProfile` issues the leaves**, in the test PKI, the enrollment service and the CPS alike.
  Charging stations are TLS servers and used to get client certificates. The authority decides what a
  certificate is for; a request that asks for `DC=CPS`, or hides one in its common name, gets the
  domain component of the authority it asked.
* **`ContractKeyCrypto` follows ISO 15118 now.** What it did before only this library could read: a
  key derivation of its own, padding that made 64 bytes out of 48, and one key in 256 a byte short.
  The -2 parameters are those of RISE-V2G and Josev. The vectors in `contract-key-wrapping.json` were
  calculated with other software, because wrapping and unwrapping with the same code agree whatever
  they do. The -20 half was still a guess here, and Phase 11 replaced it.
* **CBC authenticates nothing**, so `Unwrap` takes the contract certificate and compares. The wrong
  car gets an exception and not 32 bytes of nonsense.
* **A car gets only what it can verify.** It names the V2G roots it trusts, as issuer and serial
  number, and contracts signed under others are not offered to it. `provideSignedContractData` honours
  `cpsV2GRootCertificateFingerprint` and `xsdMsgDefNamespace`. The pool kept only the last signature of
  each contract until Phase 13.
* **A session gets its identification back**, in answers and in refusals.
* **A contract a manufacturer collects counts as delivered** and raises
  `mo.contract.delivered.to.oem`, as one a car collects does.
* **Deleting a contract revokes its certificate first**, unless `X-Skip-Revocation` says otherwise.
  `CCP_HTTPAPI.RevokedAt(...)` connects the pool to the responders of the authorities operated here; a
  pool that is not given a way to revoke does not revoke.
* **`PoolCleaner` removes what is over**: roots, vehicles and contracts that have expired, and vehicles
  and contracts that have been revoked. A status nobody can establish is not a verdict. Between two
  runs the pool neither accepts nor hands out an expired contract.

**Phase 11 — done: the messages vehicles really speak.**

* **`WWCP_OPCP_ISO15118` implements the seam** for ISO 15118-2 and -20. A project and a solution of its
  own, since the codec below it is generated from schemas nobody may redistribute.
* **Hubject's examples are its vectors.** The request, the signed contract data and the refusal in
  `ccp.v1.json` and `cps.v1.json` were made by Hubject's service. All of their signatures verify, the
  signed data survives the way from XML to EXI, and our refusal is theirs byte by byte. They also
  brought two errors in `WWCP_ISO15118` to light, both corrected there: serial numbers longer than 64
  bits, and the EXI fragment of the `eMAID`.
* **The -20 key wrapping follows the standard**: a key derivation with SHA-512 and the same other info as
  in -2, and the PCID and the contract certificate's subject key identifier as additional data. That is
  why `Wrap` and `Unwrap` take both certificates, and why certificates on secp521r1 have the short form
  of that identifier.
* **The generation is part of the request.** A vehicle gets only contracts it can read, and a refusal in
  the generation it asked in. The CPS answers 400 when a contract does not fit into the generation it
  was ordered for.
* *Not confirmed by anybody else:* everything of -20 on the wire, for which no examples are published.
  Ed448 is refused: -20 has 56 bytes for a key of 57.

**Phase 12 — done: only vehicles of a known manufacturer get a contract.**

* **The contract pool validates who asks**, before it looks for contracts: the signature of the request
  belongs to its certificate, and that certificate leads to an admitted OEM root, valid all the way.
  Until now anybody could make a certificate with the PCID of somebody else's car. The contract key was
  safe, being wrapped for the genuine one, but the contract itself was not.
* **The authorities in between** come with the request in ISO 15118-20, and from the provisioning
  certificate pool in ISO 15118-2. `AttachTo(pcp)` is enough. A vehicle that brings none and that nobody
  has published is not found, and gets the answer of ISO 15118 for that.
* **Revocation is asked about for the whole chain at once, for two seconds at most**, because a vehicle
  gives up after five. Revoked is refused. Unknown is refused as well, unless the vehicle was published
  with this very certificate: then the provisioning certificate pool did find out.
* **The test container is signed too**, so that a pool without the real codec does the same.

**Phase 13 — done: a contract may be signed under several V2G roots.**

* **A contract is its certificate, and has signatures.** `SignedContractData.Signatures` has one for each
  V2G root and generation of ISO 15118, the one filed last in front. A vehicle gets the first it can
  verify. There is still one contract: one default, one revocation, one event when it is deleted.
* **Another certificate is a renewal**, and takes the signatures of the one before with it. A car that
  knows only a root the renewed contract is not signed under yet gets nothing in the meantime, which is
  better than a contract that has been replaced and perhaps revoked.
* **The store decides**, not its callers: `SignedContractData.KeepingSignaturesOf(...)` under the lock of
  the store, so that signatures filed at once are all kept. A store of your own has to call it as well.
* **`lookupContract` and the contracts of a vehicle** honour `xsdMsgDefNamespace` and
  `cpsV2GRootCertificateFingerprint`, which they ignored, and list a contract once for each signature.
* The two generations of ISO 15118 need certificates on different curves, so a contract for both of them
  needed two EMAIDs until phase 15.

**Phase 14 — done: the provisioning service signs under all of its V2G roots.**

* **`generate/signedContractData` without a V2G root** signs the contract under every root the service has
  a signer for. An operator cannot ask for them one after the other: every call issues another
  certificate, which renews the contract. With a root named, it is that one only, as before.
* **The contract is filed once, with all of its signatures**, so there is one event, and whoever hears of
  the contract finds it complete. The signer the service prefers comes first.
* **Signers no car would accept are left out**: expired, not `DC=CPS`, or on the curve of the other
  generation of ISO 15118. If none is left, the request is refused.
* **`OnSignerSkipped` reports each of them**, with its V2G root, the contract and the reason, for every
  contract anew, except those that are only for the other generation: that is normal in a service with
  roots for both, and every reason that is reported needs somebody to act. A listener that throws is logged
  and does not cost the contract.
* **It never signs with a certificate that is expired, not valid yet or not `DC=CPS`**, not even when the
  operator names its root or brings its own contract: that is a 500 with the reason, and is reported as
  well. Another certificate for the same root is used if there is one. `cps/signer` still lists them all,
  with their validity.
* **`contractData/signed` still signs under one root**, because its answer has room for one signature. The
  operator has the certificate, and can call it once for each root.

**Phase 15 — done: contracts for both generations of ISO 15118 under one EMAID.**

* **At most one contract for each generation**, each with its own certificate and signatures. A renewal
  replaces the one of its own generation. The first one of the other generation replaces nothing, so it is
  announced as created and not as updated.
* **The default is an EMAID**, and so are deleting one and belonging to a car: all of that is about both
  contracts. `OnDefaultContractLost` waits until the last one is gone.
* **The generation has to be true**, now that it decides what is replaced. `IContractDataCodec.GenerationOf`
  says what was really signed, and the pool refuses a contract that was filed as something else. The test
  container is of no generation and accepts both.
* **Both names of ISO 15118-20 are one generation** everywhere in the pool, including the lookups, which
  used to find only what was filed under the very same name.
* **`IContractDataStore` has changed**: `Get` and `GetDefault` return a list, and `Remove` takes the contract
  and says whether the default went with it. A store of your own has to follow, and to keep the rules
  above.
* The provisioning certificate pool still had room for one certificate of a vehicle. That is phase 16.

**Phase 16 — done: vehicles with certificates for both generations of ISO 15118.**

* **At most one provisioning certificate for each generation** under a PCID. The first one of the other
  generation is no new key, so nothing is lost and nobody is told.
* **The key decides on the generation**, not what was said about it: a manufacturer that keeps to the
  schema can only say ISO 15118-2 (§5.4).
* **A new key ends the contracts of its own generation**, and so does a certificate that expires or is
  revoked. With the last certificate all contracts of the vehicle go, also those for a generation nobody
  has published it for. As the vehicle may be left without its default now, `OnDefaultContractLost` says so.
* **The provisioning service wraps against the key of the generation it was asked for**, and refuses when
  the vehicle has none. `ContractCertificateIssuerDelegate` is told the generation, and `IssuedBy` takes an
  authority for each, so one service can serve both.
* **The webhook events about a vehicle name the generation.** They always said ISO 15118-2.
* **`IProvisioningCertificateStore` has changed**: `Get` returns a list, and `Remove` takes either a vehicle
  or one certificate. A store of your own has to follow.
* A manufacturer that moves a vehicle from one generation to the other has to delete it first: publishing
  only adds the new certificate, and the pool cannot know that the old key is gone.
* **The provisioning service signs with a certificate of the generation it was asked for**, also when an
  operator brings its own contract and names no V2G root. It used to take the first one and to refuse when
  that was for the other generation. Certificates for the other one are not reported as skipped, as nothing
  is wrong with them. One of the same generation that cannot sign still is.
* **`cps/signer` says which generation a certificate is for**, by its key. It always said ISO 15118-2.

**Phase 17 — done: the provisioning service looks at what is above its signing certificates.**

* **Every certificate up to the V2G root has to be valid**, not only the one it signs with. A vehicle looks
  at all of them, and so does the contract pool. An authority that has expired is a 500 for the operator
  when there is no other certificate to sign with, and `OnSignerSkipped` names it.
* **With a `RevocationCheck` it asks whether one of them has been revoked**, the signing certificate
  included and the root not: for all of them at once, and for two seconds at most.
* **When nobody can tell, it signs nevertheless**, and `OnSignerUnchecked` says so. That is not the rule of
  phase 4, where a pool decides on the certificates of others. These are its own, and a responder that is
  down must not keep every operator from getting a contract.

## 9. Decisions taken (overridable)

1. **Namespace `cloud.charging.open.protocols.opcp`** (lowercase protocol segment, PascalCase sub-namespaces) without version suffix (single major version; split later if v2 breaks).
2. **Server emulators live in the main library**, not the test project — they are reference implementations of an open PnC ecosystem, not test doubles.
3. **Deprecated CPS endpoints are implemented** (client + server) — Hubject still operates them.
4. **ISO 15118 stays out of `WWCP_OPCP`**; opaque payloads + a seam (§5.6). `WWCP_ISO15118` is a submodule only `WWCP_OPCP_ISO15118` builds against, so that a fresh clone builds without the schemas of ISO.
5. **No new NuGet dependencies** beyond BouncyCastle 2.7.0 (JWTs hand-rolled, HMAC/AES/ECDH via BCL where possible, BC where .NET lacks: Ed448, PKCS#10 creation, PKCS#7/CMS, OCSP, X.509 building).
6. **`GET /v1/root/ctl`** implemented as typed stub (spec marks it "to be aligned by stakeholders").
