# WWCP OPCP

A C# / .NET 11 implementation of [Hubject's Open Plug&Charge Protocol
(OPCP)](https://github.com/hubject/opcp) — the set of REST interfaces that carry ISO 15118
Plug&Charge certificates between the parties of an e-mobility ecosystem: vehicle manufacturers,
e-mobility providers, charge point operators and the certificate pools between them.

This is a library, not a product. It gives you **both ends of every interface**: typed HTTP clients
for talking to an OPCP ecosystem, and HTTP server APIs implementing one. The servers exist because a
protocol you can only speak to somebody else's deployment is a protocol you cannot test — with both
ends in the box, the whole Plug&Charge lifecycle runs on a loopback socket, against a PKI generated
in-process, with no account anywhere. They are also, deliberately, the beginning of an *open*
Plug&Charge ecosystem rather than only a client for a closed one.


### What OPCP covers

Six components, specified as OpenAPI documents in the `libs/OPCP` submodule:

| Component | What it holds | Who writes | Who reads |
|---|---|---|---|
| **RCP** — Root Certificate Pool | V2G, OEM, MO and PE root CA certificates | ecosystem admin | everybody |
| **PCP** — Provisioning Certificate Pool | the OEM provisioning certificate of each vehicle, keyed by PCID: one for each generation of ISO 15118 it speaks | OEM | MO, CPS |
| **CPS** — Certificate Provisioning Service | signs contract data into an ISO 15118 `CertificateInstallationRes` | — | MO |
| **CCP** — Contract Certificate Pool | signed contract data per PCID and EMAID | CPS | CPO, OEM |
| **EST** — RFC 7030 enrollment | issues the V2G PKI's leaf certificates from a CSR | — | CPO, MO, OEM, CPS |
| **Webhooks** | change notifications, HMAC-signed | ecosystem | everybody |

plus an OAuth2 client-credentials token endpoint, which is how every one of them is authenticated.

The certificates that flow through these pools are what let a car authenticate itself by plugging in
a cable. ISO 15118 defines that conversation between vehicle and charging station; OPCP is how the
certificates it needs get to the station in the first place.


### Layout

```
WWCP_OPCP/            the library: data structures, HTTP clients, HTTP APIs, PKI
WWCP_OPCP_Tests/      NUnit tests, including a full in-process ecosystem
docs/                 implementation plan
libs/OPCP             the specification, as a submodule — read, never vendored
libs/Hermod           HTTP client/server stack, TLS, and its BouncyCastle PKI factory
libs/Styx             Illias: JSON, identifiers, the parse/serialize idiom
libs/MetrologicalCBOR.NET   CBOR for Styx, which expects it as a sibling directory
```

The specification is a submodule rather than a copy, and a test reads it on every run: OPCP ships no
changelog and no git tags, so a moved submodule pointer is the only signal that the text changed.
`SpecificationDriftTests` turns that signal into a failing build naming the document that moved.


### Build & test

```bash
git submodule update --init --recursive
```

```bash
dotnet build WWCP_OPCP.slnx
```

```bash
dotnet test WWCP_OPCP_Tests --filter "TestCategory!=LiveHubject"
```

The suite is self-contained: loopback HTTP on ephemeral ports, a PKI minted per fixture, no network.
The `LiveHubject` category is the exception — those tests talk to a real ecosystem and read
`OPCP_BASE_URL`, `OPCP_CLIENT_ID` and `OPCP_CLIENT_SECRET` from the environment; they are excluded by
default and marked `[Explicit]` on top of that.

The codec for the messages vehicles really speak is a solution of its own, because it is generated from
the schemas of ISO 15118. Those are ISO's and in no repository. Fetching them means accepting ISO's
license, which nobody can do for you, so read what the script says first:

```bash
bash libs/WWCP_ISO15118/tools/download-schemas.sh
```

```bash
dotnet test WWCP_OPCP.ISO15118.slnx --filter "TestCategory!=LiveHubject"
```

All of this runs on every push and pull request, on Windows and on Debian 13 — the same two legs
Hermod and Styx are gated on, since everything here is certificates and the two platforms do not
build and validate chains the same way.

`PlugAndChargeLifecycleTests` is the one to read first. It runs the whole story through all six
services at once: three roots admitted, a vehicle certificate enrolled through EST and published to
the PCP, a contract signed by the CPS through both of its paths, a car plugging in at a charging
station, the manufacturer collecting the same contract and **decrypting its private key with the key
it generated before any of it started**, a default-contract switch, and finally a car that is sold —
taking its contracts with it, with a partner backend having heard and HMAC-verified every step.


### Using it

Talking to an ecosystem:

```csharp
var config  = new OPCPEndpointConfig(URL.Parse("https://open.plugncharge-test.hubject.com"));
var tokens  = AccessTokenClient.CreateTokenProvider(config, clientId, clientSecret);

var roots   = await new RCP_HTTPClient(config, tokens).GetAllRootCerts(RootCertificateType.V2G);
```

Running one — each service is a Hermod `HTTPAPI` on a shared server, at its own mount path:

```csharp
var server  = await HTTPServer.StartNew(IPPort.Parse(8080));

var rcp     = new RCP_HTTPAPI(server, AccessTokenValidator: validator);
var pcp     = new PCP_HTTPAPI(server, rcp.Store, AccessTokenValidator: validator);
var ccp     = new CCP_HTTPAPI(server, rcp.Store, AccessTokenValidator: validator);

// With WWCP_OPCP_ISO15118 the pool and the provisioning service speak to real vehicles:
//   new CCP_HTTPAPI(server, rcp.Store, Codec: new ISO15118ContractDataCodec(), ...)

ccp.AttachTo(pcp);   // vehicles are validated with what is in there, and one that
                     // loses its certificate loses its contracts

await using var cleaner = new PoolCleaner([ rcp, pcp, ccp ]);
cleaner.Start();     // removes what has expired or been revoked, once an hour
```

The contract pool needs the root pool because it accepts contracts only from a certificate
provisioning service (`DC=CPS`) that chains to an admitted V2G root, and gives them only to vehicles
that chain to the admitted root of a manufacturer. A vehicle that speaks ISO 15118-2 does not send the
authorities in between, so the pool needs the provisioning certificate pool for those: attach it, or
hand over its store as `Vehicles`.

Not every car knows every V2G root, so a contract may be signed under several of them. File it once for
each, with the same contract certificate, and every car gets the signature it can verify. Another
certificate is a renewal and replaces all of them. A provisioning service that issues the contract
certificate itself signs it under all of its V2G roots at once, unless the operator names one. Listen to
its `OnSignerSkipped` to learn when one of its signing certificates was of no use, because it has expired
for example: the operator is only told when there is no other to sign with. The authorities above a
signing certificate have to be valid as well.

If you also run the authority
that issues contract certificates, tell the pool how to revoke them, or a deleted contract stays good:
`RevokeContractCertificate: CCP_HTTPAPI.RevokedAt(responder)`. Pools only notice revoked certificates
if they are given a `RevocationCheck`, and so does the provisioning service with those it signs with.
The webhook service delivers over HTTPS and to addresses on the internet only;
for partners on your own machine, give it a `WebhookDeliveryService(AllowInsecureTargets: true)`.

An `OPCPClientLogger` can be attached to any client. It elides bearer tokens, signing secrets and
the OAuth2 client secret before anything is written, and leaves bodies out entirely unless asked.


### Scope

The ISO 15118 payloads OPCP carries — `CertificateInstallationReq` / `-Res` and the signed contract
data — travel as opaque base64 on the wire, and `WWCP_OPCP` treats them that way, behind
`IContractDataCodec`. **Its default is a test container that no vehicle can read.** For real ones, hand
the services an `ISO15118ContractDataCodec` from `WWCP_OPCP_ISO15118`, which puts the EXI codec and the
XML signatures of [WWCP_ISO15118](https://github.com/OpenChargingCloud/WWCP_ISO15118) there.

| | ISO 15118-2, secp256r1 | ISO 15118-20, secp521r1 | Ed448 |
|---|---|---|---|
| Messages and signatures | checked against those of Hubject's service | as the standard has them, checked against WWCP_ISO15118 only | refused |
| Wrapping of the contract key | checked against values from other software | as the standard has it, checked against values from other software | test container only |

The codec checks that a request was signed with the key of the certificate in it, and the contract pool
that a manufacturer issued that certificate.

Currently not in scope:
 - persistence — the pools keep their state in memory, behind store interfaces
 - the organizational half of the specification: how a root certificate is delivered out of band,
   verified by fingerprint over a second channel, and admitted by an operator


### Your participation

This software is free and Open Source under [GNU Affero General Public License (AGPL)](LICENSE).
We appreciate your participation in this ongoing project, and your help to
improve it and the e-mobility ICT in general. If you find bugs, want to request
a feature or send us a pull request, feel free to use the normal GitHub
features to do so. For this please read the Contributor License Agreement
carefully and send us a signed copy or use a similar free and open license.
