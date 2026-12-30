/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP OPCP <https://github.com/OpenChargingCloud/WWCP_OPCP>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// What became of the attempt to revoke a contract certificate.
    /// </summary>
    public enum ContractRevocationStatus
    {

        /// <summary>The certificate is revoked.</summary>
        Revoked,

        /// <summary>Its issuer is not operated here, so its operator has to revoke it.</summary>
        NotIssuedHere,

        /// <summary>It should have been revoked and was not.</summary>
        Failed

    }

    /// <summary>
    /// What became of the attempt to revoke a contract certificate.
    /// </summary>
    /// <param name="Status">What became of it.</param>
    /// <param name="Reason">Why it failed, when it did.</param>
    public sealed record ContractRevocationResult(ContractRevocationStatus  Status,
                                                  String?                   Reason   = null);

    /// <summary>
    /// Have a contract certificate revoked by the authority that issued it.
    /// </summary>
    /// <param name="ContractCertificate">The contract certificate.</param>
    /// <param name="Reason">Why it is revoked.</param>
    /// <param name="CancellationToken">A token to cancel the request.</param>
    public delegate Task<ContractRevocationResult> ContractRevocationDelegate(PnCCertificate     ContractCertificate,
                                                                              RevocationReason   Reason,
                                                                              CancellationToken  CancellationToken);


    /// <summary>
    /// A Contract Certificate Pool: the contracts waiting for the cars they belong to to plug in.
    ///
    /// A charge point operator asks it what to install when a vehicle presents itself, a contract
    /// provisioning service fills it, a mobility operator deletes from it, and a vehicle
    /// manufacturer reads what its cars have.
    /// </summary>
    public class CCP_HTTPAPI : AOPCPHTTPAPI,
                               ICleanablePool
    {

        #region Data

        /// <summary>
        /// Where the Contract Certificate Pool is mounted.
        /// </summary>
        public static readonly HTTPPath DefaultRootPath = HTTPPath.Parse("/v1/ccp/");

        /// <summary>
        /// How long the pool waits for word on the certificates of a vehicle. The vehicle itself gives
        /// up after five seconds (ISO 15118-2, table 108), and that includes the way here and back.
        /// </summary>
        public static readonly TimeSpan MaximumRevocationCheckTime = TimeSpan.FromSeconds(2);

        #endregion

        #region Properties

        /// <summary>
        /// Where the roots are: those of the V2G PKIs, against which whoever signed a contract is
        /// validated, and those of the manufacturers, against which every vehicle that asks for one is.
        /// </summary>
        public IRootCertificateStore  RootCertificates    { get; }

        /// <summary>
        /// Where the provisioning certificates of the vehicles are, and with them the authorities
        /// between a vehicle and the root of its manufacturer.
        /// </summary>
        /// <remarks>
        /// A vehicle that speaks ISO 15118-2 sends its own certificate and nothing above it. Without
        /// this, the pool cannot validate such a vehicle, and refuses it. <see cref="AttachTo"/> sets it.
        /// </remarks>
        public IProvisioningCertificateStore?  Vehicles    { get; private set; }

        /// <summary>
        /// Where this pool keeps its contracts.
        /// </summary>
        public IContractDataStore     Store               { get; }

        /// <summary>
        /// What reads and writes the ISO 15118 structures the pool moves without looking inside.
        /// </summary>
        public IContractDataCodec     Codec               { get; }

        /// <summary>
        /// How the certificate of a deleted contract is revoked.
        /// </summary>
        /// <remarks>
        /// Without it nothing is revoked, which is right for a pool whose operator runs no mobility
        /// operator authority, and a hole for one that does: the certificate would go on being
        /// good after its contract is gone. <see cref="RevokedAt"/> makes one.
        /// </remarks>
        public ContractRevocationDelegate?  RevokeContractCertificate    { get; }

        /// <summary>
        /// How the pool finds out that a certificate has been revoked: that of a contract in
        /// <see cref="CleanUp"/>, and those of a vehicle that asks for one.
        /// </summary>
        /// <remarks>
        /// Without it, only expired contracts are cleaned away, and a vehicle whose certificate has
        /// been revoked gets its contract for as long as both are in the pools.
        /// </remarks>
        public RevocationCheckDelegate?     RevocationCheck              { get; }

        #endregion

        #region Events

        /// <summary>
        /// A vehicle lost the contract it charges under by default, and no other was promoted. A
        /// contract for the other generation of ISO 15118 under the same EMAID goes on being the default.
        ///
        /// The specification is deliberate about this: deleting the default does not pick a new
        /// one, because the pool choosing which contract a car charges under is not the pool's
        /// decision to make. The manufacturer is told instead.
        /// </summary>
        public event Func<PCID, EMA_Id, Task>?  OnDefaultContractLost;

        /// <summary>
        /// A contract was filed, and whether it took the place of another one. That is so for a renewed
        /// contract, and for one that has been signed under another V2G root as well, but not for the
        /// first one of the other generation of ISO 15118 under its EMAID.
        ///
        /// The webhook service listens for this: a vehicle manufacturer's backend acts on a
        /// contract appearing for one of its cars.
        /// </summary>
        public event Func<SignedContractData, Boolean, Task>?  OnContractStored;

        /// <summary>
        /// A contract was deleted.
        /// </summary>
        public event Func<SignedContractData, Task>?           OnContractRemoved;

        /// <summary>
        /// A contract is gone from the pool because its vehicle is, but its certificate could not
        /// be revoked. Somebody has to see to that.
        /// </summary>
        public event Func<SignedContractData, String, Task>?   OnContractRevocationFailed;

        /// <summary>
        /// A contract actually reached a car - installed through a charging station, or collected
        /// by a manufacturer's backend. The end of the whole story, and the one event that says
        /// the contract is in use rather than merely on file.
        /// </summary>
        public event Func<SignedContractData, Task>?           OnContractDelivered;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new Contract Certificate Pool.
        /// </summary>
        /// <param name="HTTPServer">The HTTP server to attach to.</param>
        /// <param name="RootCertificates">
        /// Where the roots of the V2G PKIs and of the manufacturers are. Not optional: a pool that did not know whom to trust would
        /// take a contract from anyone who can sign one, which is anyone.
        /// </param>
        /// <param name="Codec">An optional ISO 15118 codec, otherwise the test one.</param>
        /// <param name="Store">An optional store, otherwise an in-memory one.</param>
        /// <param name="AccessTokenValidator">An optional validator of access tokens.</param>
        /// <param name="RevokeContractCertificate">How the certificate of a deleted contract is revoked.</param>
        /// <param name="RevocationCheck">How to find out that the certificate of a contract or a vehicle has been revoked.</param>
        /// <param name="Vehicles">Where the provisioning certificates of the vehicles are, when the pool is not attached to one that has them.</param>
        /// <param name="RootPath">An optional path prefix.</param>
        public CCP_HTTPAPI(HTTPServer                      HTTPServer,
                           IRootCertificateStore           RootCertificates,
                           IContractDataCodec?             Codec                       = null,
                           IContractDataStore?             Store                       = null,
                           IAccessTokenValidator?          AccessTokenValidator        = null,
                           ContractRevocationDelegate?     RevokeContractCertificate   = null,
                           RevocationCheckDelegate?        RevocationCheck             = null,
                           IProvisioningCertificateStore?  Vehicles                    = null,
                           HTTPPath?                       RootPath                    = null)

            : base(HTTPServer,
                   AccessTokenValidator,
                   RootPath ?? DefaultRootPath,
                   I18NString.Create("OPCP Contract Certificate Pool"))

        {

            this.RootCertificates           = RootCertificates ?? throw new ArgumentNullException(nameof(RootCertificates));
            this.Store                      = Store            ?? new InMemoryContractDataStore();
            this.Codec                      = Codec            ?? new TestContractDataCodec();
            this.RevokeContractCertificate  = RevokeContractCertificate;
            this.RevocationCheck            = RevocationCheck;
            this.Vehicles                   = Vehicles;

            RegisterURLTemplates();

        }

        #endregion


        #region (static) RevokedAt(Responders)

        /// <summary>
        /// Revoke contract certificates at the responders of the authorities that issue them here.
        /// </summary>
        /// <param name="Responders">A responder for each authority whose certificates are to be revoked.</param>
        public static ContractRevocationDelegate RevokedAt(params OCSPResponder[] Responders)

            => (contractCertificate, reason, cancellationToken) => {

                   var responder = Responders.FirstOrDefault(
                                       responder => PnCChainValidator.IsIssuedBy(contractCertificate, responder.IssuerCertificate)
                                   );

                   if (responder is null)
                       return Task.FromResult(new ContractRevocationResult(ContractRevocationStatus.NotIssuedHere));

                   responder.Revoke(contractCertificate, reason);

                   return Task.FromResult(new ContractRevocationResult(ContractRevocationStatus.Revoked));

               };

        #endregion

        #region (private) Revoke(Contract, CancellationToken)

        /// <summary>
        /// Revoke the certificate of a contract, when its issuer is one operated here.
        /// </summary>
        /// <returns>Why it could not be revoked, or null when there is nothing left to do.</returns>
        private async Task<String?> Revoke(SignedContractData  Contract,
                                           CancellationToken   CancellationToken)
        {

            if (RevokeContractCertificate is null || Contract.ContractCertificate is null)
                return null;

            try
            {

                var result = await RevokeContractCertificate(
                                       Contract.ContractCertificate,
                                       RevocationReason.CessationOfOperation,
                                       CancellationToken
                                   );

                return result.Status == ContractRevocationStatus.Failed
                           ? result.Reason ?? "The issuing authority gave no reason."
                           : null;

            }
            catch (Exception e)
            {
                return e.Message;
            }

        }

        #endregion

        #region CleanUp(Timestamp = null, CancellationToken = default)

        /// <summary>
        /// Remove the contracts whose certificates have expired or been revoked.
        /// </summary>
        /// <param name="Timestamp">The moment to judge by, or now.</param>
        /// <param name="CancellationToken">An optional token to cancel the cleaning.</param>
        /// <returns>How many contracts were removed.</returns>
        /// <remarks>
        /// A contract whose revocation status cannot be established stays: a responder that is
        /// down for an hour must not empty the pool.
        /// </remarks>
        public async Task<UInt32> CleanUp(DateTimeOffset?    Timestamp           = null,
                                          CancellationToken  CancellationToken   = default)
        {

            var timestamp  = Timestamp ?? DateTimeOffset.UtcNow;
            var count      = 0U;

            foreach (var contract in await Store.GetAll())
            {

                CancellationToken.ThrowIfCancellationRequested();

                if (contract.ContractCertificate is null)
                    continue;

                if (!HasExpired(contract, timestamp) && !await IsRevoked(contract, CancellationToken))
                    continue;

                // Only what was looked at: the contract may have been renewed since.
                var removed = await Store.Remove(contract);

                if (removed is null)
                    continue;

                count++;

                await Announce(removed);

            }

            return count;

        }

        private static Boolean HasExpired(SignedContractData  Contract,
                                          DateTimeOffset      Timestamp)

            => Contract.ContractCertificate is not null &&
               Contract.ContractCertificate.NotAfter < Timestamp;

        private async Task<Boolean> IsRevoked(SignedContractData  Contract,
                                              CancellationToken   CancellationToken)
        {

            if (RevocationCheck is null ||
                !Codec.TryReadSignedContractData(Contract.SignedContractDataXML, out var contractData, out _))
            {
                return false;
            }

            var issuer = contractData.SubCAs.FirstOrDefault(
                             subCA => PnCChainValidator.IsIssuedBy(contractData.ContractCertificate, subCA)
                         );

            return issuer is not null &&
                   (await RevocationCheck(contractData.ContractCertificate, issuer, CancellationToken)).IsRevoked;

        }

        #endregion

        #region (private) Announce(Removed)

        /// <summary>
        /// Say that a contract is gone - and that its vehicle has no default any more, when that is
        /// so.
        /// </summary>
        private async Task Announce(ContractDataRemoved Removed)
        {

            if (OnContractRemoved is not null)
                await OnContractRemoved.Invoke(Removed.Contract);

            // Deleting the default leaves the vehicle without one, on purpose.
            if (Removed.LostDefault && OnDefaultContractLost is not null)
                await OnDefaultContractLost.Invoke(Removed.Contract.PCID, Removed.Contract.EMAId);

        }

        #endregion


        #region AttachTo(ProvisioningCertificatePool)

        /// <summary>
        /// Listen to a Provisioning Certificate Pool, and follow what happens to its vehicles. Unless
        /// the pool was given vehicles already, it validates those that ask for a contract with the
        /// help of this one.
        /// </summary>
        /// <param name="ProvisioningCertificatePool">The provisioning certificate pool to follow.</param>
        /// <remarks>
        /// Both cases mean the same thing: the car can no longer prove it is the car these
        /// contracts were written for. Leaving them in the pool would leave them to fail at a
        /// charging station instead, which is a worse place to find out.
        ///
        /// A car may have a certificate for each generation of ISO 15118, and a contract is written
        /// against one of them. The contracts of the other generation go on being good, until the car
        /// has no certificate left.
        /// </remarks>
        public void AttachTo(PCP_HTTPAPI ProvisioningCertificatePool)
        {

            Vehicles ??= ProvisioningCertificatePool.Store;

            ProvisioningCertificatePool.OnProvisioningCertificateDeleted += async (pcid, certificate) => {

                if (await ProvisioningCertificatePool.Store.Contains(pcid))
                    await DropContractsOf(pcid, certificate.Generation);

                else
                    await DropContractsOf(pcid);

            };

            ProvisioningCertificatePool.OnVehicleKeyChanged              += (pcid, certificate)
                => DropContractsOf(pcid, certificate.Generation);

        }

        /// <summary>
        /// Take every contract of one vehicle out of the pool, and say so.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <remarks>
        /// Each one is announced individually rather than the cascade being announced as a whole:
        /// a mobility operator that had written one of these contracts needs to hear about that
        /// contract, not about a vehicle it may know nothing else about.
        ///
        /// Their certificates are revoked as well. Where that fails the contract is gone all the
        /// same, unlike one that is deleted by itself: kept, it would be handed to a car that has
        /// been sold.
        /// </remarks>
        private async Task DropContractsOf(PCID PCID)
        {

            foreach (var contract in await Store.RemoveByVehicle(PCID))
            {

                await RevokeRemoved(contract);

                if (OnContractRemoved is not null)
                    await OnContractRemoved.Invoke(contract);

            }

        }

        /// <summary>
        /// Take the contracts one vehicle has for one generation of ISO 15118 out of the pool, and say
        /// so. The vehicle is still there, so it matters when its default was among them.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <param name="Generation">The generation of ISO 15118 its old key was for.</param>
        private async Task DropContractsOf(PCID PCID, XSD_MsgDefNamespace Generation)
        {

            foreach (var contract in (await Store.GetByVehicle(PCID)).Where(contract => contract.IsFor(Generation)))
            {

                var removed = await Store.Remove(contract);

                if (removed is null)
                    continue;

                await RevokeRemoved(removed.Contract);
                await Announce     (removed);

            }

        }

        /// <summary>
        /// Revoke the certificate of a contract that is gone already, and report when that fails.
        /// </summary>
        private async Task RevokeRemoved(SignedContractData Contract)
        {

            var failure = await Revoke(Contract, CancellationToken.None);

            if (failure is not null && OnContractRevocationFailed is not null)
                await OnContractRevocationFailed.Invoke(Contract, failure);

        }

        #endregion


        #region (private) RegisterURLTemplates()

        private void RegisterURLTemplates()
        {

            #region POST    ~/v1/ccp/signedContractData                    getSignedContractData

            AddHandler(
                HTTPMethod.POST,
                Route("signedContractData"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.CPO))
                        return response;

                    if (!TryParseJSONBody(request, out var json, out response))
                        return response;

                    // Default true: an operator that says nothing gets an answer its charging
                    // station can pass on.
                    var alwaysReturnEXI = ReadBooleanHeader(request, CCP_HTTPClient.AlwaysReturnEXIHeader, true);

                    // The 'broadcast' header is not read. Set, it forbids passing the request on to
                    // other ecosystems, and this pool never does.

                    #region Read what the vehicle asked for

                    var requestText = json.Value<String>("certificateInstallationReq");

                    if (requestText.IsNullOrEmpty())
                        return Refuse(request, HTTPStatusCode.BadRequest, "EXI format is invalid!");

                    Byte[] installationRequest;

                    try
                    {
                        installationRequest = Convert.FromBase64String(requestText!);
                    }
                    catch
                    {
                        return Refuse(request, HTTPStatusCode.BadRequest, "EXI format is invalid!");
                    }

                    if (!Codec.TryDecodeInstallationRequest(installationRequest, out var decoded, out var decodeError))
                        return Refuse(request, HTTPStatusCode.BadRequest, decodeError);

                    #endregion

                    #region Is it a vehicle of a manufacturer we know?

                    var (isKnown, refusal) = await ValidateVehicle(decoded, request.CancellationToken);

                    if (refusal is not null)
                        return Refuse(request, HTTPStatusCode.BadRequest, refusal);

                    #endregion

                    #region Pick a contract

                    var now       = DateTimeOffset.UtcNow;
                    var trusted   = await RootsKnownTo(decoded);

                    // A contract that is over is one the vehicle would refuse, and so is one that is
                    // only signed under V2G roots it has never heard of, or written in another
                    // generation of ISO 15118. Of several signatures it can verify, it gets the one
                    // that was filed last.
                    var contracts = (isKnown ? await Store.GetByVehicle(decoded.PCID) : []).
                                        Where     (contract  => !HasExpired(contract, now)).
                                        SelectMany(contract  => contract.SignedAs(signature => decoded.CanRead(signature.XSDMsgDefNamespace) &&
                                                                                               (trusted is null ||
                                                                                                trusted.Contains(signature.CpsV2GRootCertificateFingerprint ?? ""))).
                                                                         Take(1)).
                                        ToArray();

                    // What the vehicle asked for first, if it has it; otherwise its default.
                    // For ISO 15118-2 exactly one contract goes back, which is why the array
                    // below never has more than one member - it is preparation for -20.
                    var chosen    = decoded.PrioritizedEMAIds.
                                        Select(emaId => contracts.FirstOrDefault(contract => contract.EMAId == emaId)).
                                        FirstOrDefault(contract => contract is not null)
                                    ?? contracts.FirstOrDefault(contract => contract.IsDefault);

                    #endregion

                    #region Nothing to install

                    if (chosen is null)
                    {

                        if (!alwaysReturnEXI)
                            return Refuse(request, HTTPStatusCode.NotFound, "Contract or Vehicle not found.");

                        // An HTTP 404 whose body is a perfectly good ISO 15118 response. The
                        // charging station relaying it speaks ISO 15118, not HTTP, and has to
                        // be given something it can pass on to the car.
                        return Respond(request,
                                       HTTPStatusCode.NotFound,
                                       WrapInstallation(Codec.EncodeNegativeResponse("Contract or Vehicle not found.",
                                                                                     decoded.SessionId,
                                                                                     decoded.XSDMsgDefNamespace),
                                                        null));

                    }

                    #endregion

                    if (!Codec.TryEncodeInstallationResponse(chosen.SignedContractDataXML, out var installationResponse, out var encodeError, decoded.SessionId))
                        return Refuse(request, HTTPStatusCode.InternalServerError, encodeError);

                    // The end of the whole story: a contract left the pool for the car it was
                    // written for.
                    if (OnContractDelivered is not null)
                        await OnContractDelivered.Invoke(chosen);

                    return Respond(request,
                                   HTTPStatusCode.OK,
                                   WrapInstallation(installationResponse, chosen));

                }
            );

            #endregion

            #region PUT     ~/v1/ccp/signedContractData                    addSignedContractData

            AddHandler(
                HTTPMethod.PUT,
                Route("signedContractData"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.CPS))
                        return response;

                    if (!TryParseJSONBody(request, out var json, out response))
                        return response;

                    if (!SignedContractData.TryParse(json, out var contractData, out var errorResponse))
                        return Refuse(request, HTTPStatusCode.BadRequest, errorResponse);

                    // The pool reads what it was handed - both to check that the signature is
                    // real and to learn what it is holding, none of which the request states.
                    if (!Codec.TryReadSignedContractData(contractData.SignedContractDataXML, out var inner, out var readError))
                        return Refuse(request, HTTPStatusCode.BadRequest, readError);

                    #region What was signed has to be what the request says it is

                    if (inner.Contract != contractData.EMAId)
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      $"The given EMAID '{contractData.EMAId}' is not the contract that was signed!");

                    // It decides which contract this one replaces.
                    if (Codec.GenerationOf(contractData.SignedContractDataXML) is XSD_MsgDefNamespace generation &&
                        !generation.IsSameGenerationAs(contractData.XSDMsgDefNamespace))
                    {
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      $"The signed contract data is not '{contractData.XSDMsgDefNamespace}', but '{generation}'!");
                    }

                    if (inner.ContractCertificate.NotAfter < DateTimeOffset.UtcNow)
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      "The validUntil date of contract certificate is in the past.");

                    #endregion

                    #region And whoever signed it has to be somebody

                    // A genuine signature only says that the data is what its signer signed. Who
                    // that signer is follows from the V2G root it chains to, and from saying that
                    // it is a provisioning service - the same check a vehicle makes before it
                    // installs the contract.
                    if (!Codec.TryReadSigner(contractData.SignedContractDataXML, out var signer, out var signerSubCAs, out var signerError))
                        return Refuse(request, HTTPStatusCode.BadRequest, signerError);

                    var v2gRoots    = (await RootCertificates.GetAll(RootCertificateType.V2G)).
                                          Select(rootCertificate => rootCertificate.Certificate).
                                          ToArray();

                    var validation  = PnCChainValidator.ValidateContractDataSigner(signer, signerSubCAs, v2gRoots);

                    if (!validation.IsValid)
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      $"The signer of this contract data is not trusted: {validation.Reason}");

                    #endregion

                    // The root is the one that was found, not the one the request may have named.
                    var stored      = await Store.Add(
                                                contractData.With(
                                                    ContractCertificate:               inner.ContractCertificate,
                                                    CpsV2GRootCertificateFingerprint:  validation.Anchor!.SHA256Fingerprint
                                                )
                                            );

                    if (stored is null)
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      "Invalid Tupple - EMAID is already used by other PCID.");

                    if (OnContractStored is not null)
                        await OnContractStored.Invoke(stored.Contract, stored.Replaced);

                    return Respond(request, HTTPStatusCode.Created, stored.Contract.ToContractInfo());

                }
            );

            #endregion

            #region DELETE  ~/v1/ccp/signedContractData/{emaid}            deleteSignedContractData

            AddHandler(
                HTTPMethod.DELETE,
                // The specification puts three different things at this position: an EMAID to
                // delete, a PCID to list, and a PCID that starts a longer path. A route tree
                // cannot hold two names for one segment, so they share one and each handler
                // reads it as what its own operation means.
                Route("signedContractData/{id}"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.MO,
                                                                        OPCPRole.MO_ExternalPKI, OPCPRole.MO_V2GPKI))
                        return response;

                    if (!TryParseURLParameter<EMA_Id>(request, "id", EMA_Id.TryParse,
                                                      "EMAID", out var emaId, out response))
                        return response;

                    if (!TryAuthorizeFor(request, tokenInfo, emaId, out response))
                        return response;

                    var contracts       = await Store.Get(emaId);

                    if (contracts.Count == 0)
                        return Refuse(request,
                                      HTTPStatusCode.NotFound,
                                      "The contract for the given EMAID not found.");

                    var skipRevocation  = ReadBooleanHeader(request, CCP_HTTPClient.SkipRevocationHeader, false);
                    var failures        = new List<String>();
                    var changed         = false;

                    // The request can only name the EMAID, so the contracts for both generations of
                    // ISO 15118 go. Each on its own: that one of them has to stay is no reason to
                    // keep the other, whose certificate may be revoked by now.
                    foreach (var contract in contracts)
                    {

                        // Revoked first and deleted afterwards. The other way round, a revocation that
                        // fails would leave a good certificate nobody remembers.
                        var failure = skipRevocation
                                          ? null
                                          : await Revoke(contract, request.CancellationToken);

                        if (failure is not null)
                        {
                            failures.Add(contracts.Count > 1
                                             ? $"{contract.XSDMsgDefNamespace}: {failure}"
                                             : failure);
                            continue;
                        }

                        var removed = await Store.Remove(contract);

                        if (removed is null)
                            changed = true;
                        else
                            await Announce(removed);

                    }

                    if (failures.Count > 0)
                        return Refuse(request,
                                      HTTPStatusCode.InternalServerError,
                                      $"The contract certificate could not be revoked, so the contract was not deleted: {String.Join("; ", failures)}");

                    if (changed)
                        return Refuse(request,
                                      HTTPStatusCode.Conflict,
                                      "The contract was changed while it was being deleted.");

                    return Respond(request, HTTPStatusCode.OK);

                }
            );

            #endregion

            #region GET     ~/v1/ccp/provideSignedContractData/{emaid}/{pcid}   provideSignedContractData

            AddHandler(
                HTTPMethod.GET,
                Route("provideSignedContractData/{emaid}/{pcid}"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.OEM))
                        return response;

                    if (!TryParseURLParameter<EMA_Id>(request, "emaid", EMA_Id.TryParse,
                                                      "EMAID", out var emaId, out response))
                        return response;

                    if (!TryParseURLParameter<PCID>(request, "pcid", PCID.TryParse,
                                                    "PCID", out var pcid, out response))
                        return response;

                    if (!TryAuthorizeFor(request, tokenInfo, pcid, out response))
                        return response;

                    #region What the manufacturer wants it to look like

                    if (!TryParseSessionId(request.QueryString.GetString("sessionID"), out var sessionId))
                        return Refuse(request,
                                      HTTPStatusCode.BadRequest,
                                      "Invalid SessionID format, make sure the length is maximum 8 characters and it is represented in HEX binary");

                    if (!TryReadWantedSignature(request, out var isWanted, out response))
                        return response;

                    #endregion

                    // Signed in no way the manufacturer can use for this car is as good as not there.
                    // Whoever does not say which generation of ISO 15118 it is about gets ISO 15118-2
                    // if there is a choice, which is the default in the specification.
                    var contract = (await Store.Get(emaId)).
                                       Where         (held => held.PCID == pcid).
                                       SelectMany    (held => held.SignedAs(isWanted)).
                                       FirstOrDefault();

                    if (contract is null)
                        return Refuse(request,
                                      HTTPStatusCode.NotFound,
                                      "The contract for the given EMAID not found.");

                    if (!Codec.TryEncodeInstallationResponse(contract.SignedContractDataXML, out var installationResponse, out var encodeError, sessionId))
                        return Refuse(request, HTTPStatusCode.InternalServerError, encodeError);

                    // The specification counts this as a delivery just like a car plugging in.
                    if (OnContractDelivered is not null)
                        await OnContractDelivered.Invoke(contract);

                    // Flat, not wrapped: a different operation with a different shape, and the
                    // manufacturer still has to make the ISO checks itself before handing this
                    // to a car.
                    return Respond(request,
                                   HTTPStatusCode.OK,
                                   JSONObject.Create(
                                       new JProperty("certificateInstallationRes",  Convert.ToBase64String(installationResponse)),
                                       new JProperty("xsdMsgDefNamespace",          contract.XSDMsgDefNamespace.ToString()),
                                       contract.CpsV2GRootCertificateFingerprint.IsNotNullOrEmpty()
                                           ? new JProperty("cpsV2GRootCertificateFingerprint", contract.CpsV2GRootCertificateFingerprint)
                                           : null
                                   ));

                }
            );

            #endregion

            #region POST    ~/v1/ccp/signedContractData/{pcid}/{emaid}/default   setDefaultContract

            AddHandler(
                HTTPMethod.POST,
                Route("signedContractData/{id}/{emaid}/default"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.OEM))
                        return response;

                    if (!TryParseURLParameter<PCID>(request, "id", PCID.TryParse,
                                                    "PCID", out var pcid, out response))
                        return response;

                    if (!TryParseURLParameter<EMA_Id>(request, "emaid", EMA_Id.TryParse,
                                                      "EMAID", out var emaId, out response))
                        return response;

                    if (!TryAuthorizeFor(request, tokenInfo, pcid, out response))
                        return response;

                    return await Store.SetDefault(pcid, emaId)

                               ? Respond(request, HTTPStatusCode.OK)

                               : Refuse(request,
                                        HTTPStatusCode.BadRequest,
                                        "The contract for the given EMAID not found.");

                }
            );

            #endregion

            #region GET     ~/v1/ccp/lookupContract/{emaid}                lookupContract

            AddHandler(
                HTTPMethod.GET,
                Route("lookupContract/{emaid}"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.OEM, OPCPRole.CPO,
                                                                        OPCPRole.MO, OPCPRole.MO_ExternalPKI, OPCPRole.MO_V2GPKI))
                        return response;

                    if (!TryParseURLParameter<EMA_Id>(request, "emaid", EMA_Id.TryParse,
                                                      "EMAID", out var emaId, out response))
                        return response;

                    // The roles matrix opens this to mobility operators and the interface document
                    // to manufacturers and charge point operators, so it is open to all three. An
                    // operator is asked whose contract it is, a manufacturer whose car - and only a
                    // charge point operator, which anybody's car may plug in at, is asked neither.
                    var mayLookUpAny  = AccessTokenValidator is null || tokenInfo.HasRole(OPCPRole.CPO);
                    var isOwnContract = mayLookUpAny || (tokenInfo.MayActFor(emaId) &&
                                                         tokenInfo.HasAnyRole(OPCPRole.MO, OPCPRole.MO_ExternalPKI, OPCPRole.MO_V2GPKI));

                    if (!isOwnContract && !tokenInfo.HasRole(OPCPRole.OEM))
                        return Refuse(request,
                                      HTTPStatusCode.Forbidden,
                                      $"The given token is not authorized for the e-mobility provider '{emaId.ProviderId}'!");

                    if (!TryReadWantedSignature(request, out var isWanted, out response))
                        return response;

                    // Somebody else's car is answered as not found: the request names no vehicle,
                    // and a refusal would confirm that the contract exists.
                    var signed   = (await Store.Get(emaId)).
                                       Where     (contract => isOwnContract || tokenInfo.MayActFor(contract.PCID)).
                                       SelectMany(contract => contract.SignedAs(isWanted)).
                                       ToArray();

                    if (signed.Length == 0)
                        return Refuse(request,
                                      HTTPStatusCode.NotFound,
                                      "The contract for the given EMAID not found.");

                    return Respond(request,
                                   HTTPStatusCode.OK,
                                   WrapContracts(signed));

                }
            );

            #endregion

            #region GET     ~/v1/ccp/signedContractData/{pcid}             getContracts

            AddHandler(
                HTTPMethod.GET,
                Route("signedContractData/{id}"),
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: async request => {

                    if (!TryAuthenticate(request, out var tokenInfo, out var response))
                        return response;

                    if (!TryAuthorize(request, tokenInfo, out response, OPCPRole.OEM))
                        return response;

                    if (!TryParseURLParameter<PCID>(request, "id", PCID.TryParse,
                                                    "PCID", out var pcid, out response))
                        return response;

                    if (!TryAuthorizeFor(request, tokenInfo, pcid, out response))
                        return response;

                    if (!TryReadWantedSignature(request, out var isWanted, out response))
                        return response;

                    return Respond(request,
                                   HTTPStatusCode.OK,
                                   WrapContracts((await Store.GetByVehicle(pcid)).
                                                     SelectMany(contract => contract.SignedAs(isWanted))));

                }
            );

            #endregion

        }

        #endregion


        #region (private) ValidateVehicle(InstallationRequest, CancellationToken)

        /// <summary>
        /// Whether a vehicle is what it says it is: its certificate has to lead to a root of a
        /// manufacturer that was admitted here ([V2G2-894]). That it has the key of that certificate
        /// was verified when its request was read.
        /// </summary>
        /// <returns>
        /// Whether there is any use in looking for contracts, and why the request has to be refused, if
        /// it has to be.
        /// </returns>
        /// <remarks>
        /// <para>
        /// A vehicle that sends no authorities along and that nobody has published cannot be validated.
        /// It is not refused for that: the specification has an answer for a vehicle that is not
        /// found, which it is able to read.
        /// </para>
        /// <para>
        /// A certificate that is known to be revoked is refused. When nobody can tell, it depends on
        /// whether the vehicle was published with this very certificate. If it was, the provisioning
        /// certificate pool did find out, and a responder that is down for an hour must not keep every
        /// car of a manufacturer from getting its contract. If it was not, nobody has ever asked, and
        /// not knowing is not the same as good.
        /// </para>
        /// <para>
        /// ISO 15118 also wants the domain component "OEM" in the certificate. The one in the example of
        /// the specification has none, so its absence is not held against anybody. What a certificate
        /// is for follows from its root here: only those of manufacturers are looked at.
        /// </para>
        /// </remarks>
        private async Task<(Boolean IsKnown, String? Refusal)> ValidateVehicle(CertificateInstallationRequest  InstallationRequest,
                                                                               CancellationToken               CancellationToken)
        {

            // One for each generation of ISO 15118 the vehicle speaks. The authorities of the other
            // one do no harm: the path to the root is found among all of them.
            var published  = Vehicles is not null
                                 ? await Vehicles.Get(InstallationRequest.PCID)
                                 : [];

            var subCAs     = InstallationRequest.ProvisioningSubCAs.
                                 Concat(published.SelectMany(certificate => certificate.SubCAs)).
                                 ToArray();

            var result     = PnCChainValidator.ValidateProvisioningCertificate(
                                 InstallationRequest.ProvisioningCertificate,
                                 subCAs,
                                 (await RootCertificates.GetAll(RootCertificateType.OEM)).Select(rootCertificate => rootCertificate.Certificate),
                                 InstallationRequest.PCID
                             );

            if (!result.IsValid && subCAs.Length == 0 && Vehicles is not null)
                return (false, null);

            if (!result.IsValid)
                return (false, $"The provisioning certificate of the vehicle is not acceptable: {result.Reason}");

            if (RevocationCheck is not null)
            {

                // All at once: a car is waiting for this.
                var statuses     = await Task.WhenAll(
                                             result.Path.Zip(
                                                 result.Path.Skip(1),
                                                 (certificate, issuer) => AskForRevocation(certificate, issuer, CancellationToken)
                                             )
                                         );

                var wasPublished = published.Any(certificate => certificate.VehicleCertificate == InstallationRequest.ProvisioningCertificate);

                for (var i = 0; i < statuses.Length; i++)
                {

                    if (statuses[i].IsRevoked)
                        return (false, $"The provisioning certificate of the vehicle is not acceptable: '{result.Path[i].CommonName}' has been revoked!");

                    if (!statuses[i].IsGood && !wasPublished)
                        return (false, $"The provisioning certificate of the vehicle is not acceptable: The revocation status of '{result.Path[i].CommonName}' could not be established: {statuses[i].Reason}");

                }

            }

            return (true, null);

        }

        /// <summary>
        /// Ask whether a certificate has been revoked, but not for longer than a vehicle can wait.
        /// </summary>
        private async Task<OCSPResult> AskForRevocation(PnCCertificate     Certificate,
                                                        PnCCertificate     Issuer,
                                                        CancellationToken  CancellationToken)
        {

            try
            {
                return await RevocationCheck!(Certificate, Issuer, CancellationToken).
                                 WaitAsync(MaximumRevocationCheckTime, CancellationToken);
            }
            catch (Exception e) when (!CancellationToken.IsCancellationRequested)
            {
                return OCSPResult.Unknown(e.Message);
            }

        }

        #endregion

        #region (private) RootsKnownTo(InstallationRequest)

        /// <summary>
        /// The fingerprints of the admitted V2G roots a vehicle says it trusts, or null when it
        /// names none and there is nothing to go by.
        /// </summary>
        private async Task<HashSet<String>?> RootsKnownTo(CertificateInstallationRequest InstallationRequest)
        {

            var named = InstallationRequest.RootCertificateIds.ToArray();

            if (named.Length == 0)
                return null;

            return (await RootCertificates.GetAll(RootCertificateType.V2G)).
                       Select(rootCertificate => rootCertificate.Certificate).
                       Where (certificate     => named.Any(id => id.Names(certificate))).
                       Select(certificate     => certificate.SHA256Fingerprint).
                       ToHashSet(StringComparer.OrdinalIgnoreCase);

        }

        #endregion

        #region (private) TryReadWantedSignature(Request, out IsWanted, out Response)

        /// <summary>
        /// Read which signatures of a contract a request is about: those for one generation of
        /// ISO 15118, those under one V2G root, or all of them.
        /// </summary>
        private Boolean TryReadWantedSignature(HTTPRequest                                         Request,
                                               [NotNullWhen(true)]  out Func<ContractSignature, Boolean>?  IsWanted,
                                               [NotNullWhen(false)] out HTTPResponse?              Response)
        {

            IsWanted  = null;
            Response  = null;

            var namespaceText    = Request.QueryString.GetString("xsdMsgDefNamespace");
            var wantedNamespace  = XSD_MsgDefNamespace.TryParse(namespaceText ?? "");
            var wantedRoot       = Request.QueryString.GetString("cpsV2GRootCertificateFingerprint");

            if (namespaceText.IsNotNullOrEmpty() && !wantedNamespace.HasValue)
            {
                Response = Refuse(Request,
                                  HTTPStatusCode.BadRequest,
                                  $"'{namespaceText}' is not a valid ISO 15118 message definition namespace!");
                return false;
            }

            IsWanted = signature => (!wantedNamespace.HasValue  || signature.XSDMsgDefNamespace.IsSameGenerationAs(wantedNamespace.Value)) &&
                                    (wantedRoot.IsNullOrEmpty() || signature.IsUnder(wantedRoot));

            return true;

        }

        #endregion

        #region (private, static) TryParseSessionId(Text, out SessionId)

        /// <summary>
        /// Read an ISO 15118 session identification: up to eight bytes in hexadecimal.
        /// </summary>
        /// <remarks>
        /// The specification's error message says eight characters. ISO 15118 has eight bytes, and
        /// that is what a session identification of a vehicle has.
        /// </remarks>
        private static Boolean TryParseSessionId(String? Text, out Byte[]? SessionId)
        {

            SessionId = null;

            // The parameter may be there and empty.
            if (Text.IsNullOrEmpty())
                return true;

            if (Text!.Length > 16 || Text.Length % 2 != 0 || !Text.All(Char.IsAsciiHexDigit))
                return false;

            SessionId = Convert.FromHexString(Text);
            return true;

        }

        #endregion

        #region (private, static) WrapInstallation(Response, Contract)

        /// <summary>
        /// The shape the hot path answers in: a CCPResponse around an array of one entry per
        /// contract, each with a messageDef inside it.
        /// </summary>
        private static JObject WrapInstallation(Byte[]               Response,
                                                SignedContractData?  Contract)

            => new (
                   new JProperty("CCPResponse",
                       new JObject(
                           new JProperty("emaidContent",
                               new JArray(
                                   new JObject(
                                       new JProperty("messageDef",
                                           JSONObject.Create(

                                               new JProperty("certificateInstallationRes",  Convert.ToBase64String(Response)),

                                               Contract is not null
                                                   ? new JProperty("emaid",                 Contract.EMAId.ToString())
                                                   : null,

                                               Contract?.Metadata.IsNotNullOrEmpty() == true
                                                   ? new JProperty("metaData",              Contract.Metadata)
                                                   : null,

                                               Contract?.CpsV2GRootCertificateFingerprint.IsNotNullOrEmpty() == true
                                                   ? new JProperty("cpsV2GRootCertificateFingerprint", Contract.CpsV2GRootCertificateFingerprint)
                                                   : null

                                           ))
                                   )
                               ))
                       ))
               );

        #endregion

        #region (private, static) WrapContracts(Contracts)

        /// <summary>
        /// The shape a lookup answers in: one entry for each signature, since an entry has room for
        /// one generation of ISO 15118 and one V2G root.
        /// </summary>
        private static JObject WrapContracts(IEnumerable<SignedContractData> Contracts)

            => new (
                   new JProperty("XMLContracts",
                       new JArray(Contracts.Select(contract => contract.ToContractInfo())))
               );

        #endregion

        #region (private, static) ReadBooleanHeader(Request, Name, Default)

        private static Boolean ReadBooleanHeader(HTTPRequest  Request,
                                                 String       Name,
                                                 Boolean      Default)
        {

            var value = Request.GetHeaderField(Name);

            return value.IsNullOrEmpty()
                       ? Default
                       : value!.Trim().Equals("true", StringComparison.OrdinalIgnoreCase);

        }

        #endregion

    }

}
