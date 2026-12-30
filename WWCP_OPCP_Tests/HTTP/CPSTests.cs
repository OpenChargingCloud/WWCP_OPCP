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

using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.PKI;

using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.HTTP
{

    /// <summary>
    /// The Certificate Provisioning Service: the only signature a vehicle will accept on a
    /// contract, and therefore the only way anything gets into the contract certificate pool.
    /// </summary>
    [TestFixture]
    public class CPSTests : AOPCPEcosystemTests
    {

        #region Data

        private static readonly PCID    pcid    = PCID.  Parse("ECD12345671234567");
        private static readonly PCID    pcid2   = PCID.  Parse("ECD76543217654321");
        private static readonly EMA_Id  emaId   = EMA_Id.Parse("DEECD123456789");
        private static readonly EMA_Id  emaId2  = EMA_Id.Parse("DEECD987654321");

        private IssuedCertificate vehicle = null!;

        /// <summary>
        /// A car that exists, an ecosystem that knows the three roots, and the car published in
        /// the provisioning certificate pool - which is where the contract provisioning service
        /// looks for the key it wraps a contract against.
        /// </summary>
        [SetUp]
        public async Task PrepareEcosystem()
        {

            vehicle = pki.IssueProvisioningCertificate(pcid);

            await SeedRootCertificates();

            await NewPCPClient([ OPCPRole.OEM ], [ WMI.Parse("ECD") ]).AddOEMProvCert(
                      new ProvisioningCertificate(vehicle.Certificate,
                                                  pki.OEMSubCA1.Certificate,
                                                  pki.OEMSubCA2.Certificate));

        }

        /// <summary>
        /// The contracts these tests file are filed through the service rather than by hand, so
        /// the fixture's own bookkeeping does not know about them.
        /// </summary>
        [TearDown]
        public async Task RemoveContracts()
        {
            foreach (var contract in new[] { emaId, emaId2 })
                await TakeOutOfThePool(contract);
        }


        private CPS_HTTPClient MobilityOperator(EMA_Id? For = null)
            => new (baseURL, TokenFor([ OPCPRole.MO, OPCPRole.MO_ExternalPKI ],
                                      null,
                                      [ (For ?? emaId).ProviderId ]));

        private CPS_HTTPClient MobilityOperatorWithoutPKI(EMA_Id? For = null)
            => new (baseURL, TokenFor([ OPCPRole.MO_V2GPKI ],
                                      null,
                                      [ (For ?? emaId).ProviderId ]));

        private CCP_HTTPClient ChargePointOperator()
            => new (baseURL, TokenFor(OPCPRole.CPO));

        /// <summary>
        /// Contract data as an operator with its own PKI brings it: a contract certificate it
        /// issued itself, and the contract's private key already wrapped for one car.
        /// </summary>
        private ContractData OwnContractData(EMA_Id             EMAId,
                                             IssuedCertificate  Vehicle,
                                             Boolean            OwnPKI   = true)
        {

            var contract  = pki.IssueContractCertificate(EMAId, OwnPKI);
            var wrapped   = ContractKeyCrypto.Wrap(contract.PrivateKey, contract.Certificate, Vehicle.Certificate);
            var subCAs    = contract.SubCAs.ToArray();

            return new ContractData(
                       contract.Certificate,
                       subCAs[^1],
                       wrapped.EncryptedPrivateKey,
                       wrapped.DHPublicKey,
                       subCAs.Length > 1 ? subCAs[0] : null,
                       EMAId
                   );

        }

        /// <summary>
        /// Read the contract out of what the service signed, which is also the check that the
        /// signature is genuine - the codec refuses to read data it cannot verify.
        /// </summary>
        private static ContractData Read(Byte[] SignedData)
        {

            Assert.That(new TestContractDataCodec().TryReadSignedContractData(SignedData, out var contractData, out var why),
                        Is.True, why);

            return contractData!;

        }

        #endregion


        #region An_operator_with_its_own_PKI_gets_its_contract_signed()

        /// <summary>
        /// The plain case: an operator brings a contract it issued itself and gets back something
        /// a vehicle will accept. Nothing is filed, because the request named no vehicle.
        /// </summary>
        [Test]
        public async Task An_operator_with_its_own_PKI_gets_its_contract_signed()
        {

            var signed = await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle));

            Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());

            Assert.Multiple(() => {

                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Created));
                Assert.That(signed.Data!.EMAId,     Is.EqualTo(emaId));
                Assert.That(signed.Data.SignedData, Is.Not.Empty);

                // Which V2G root this signature can be verified against - the whole of what an
                // operator needs in order to know whether its cars will accept the result.
                Assert.That(signed.Data.CpsV2GRootCertificateFingerprint,
                            Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint));

                Assert.That(signed.Data.CpsRootDistinguishedName,
                            Is.EqualTo(pki.V2GRoot.Certificate.SubjectName));

                Assert.That(signed.Data.PCID,       Is.Null, "No vehicle was named.");

            });

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty,
                        "Without a PCID nothing is filed - the operator files it itself.");

        }

        #endregion

        #region Naming_the_vehicle_is_what_files_the_contract_in_the_pool()

        /// <summary>
        /// The same request with a PCID in it, which is the whole difference between this
        /// operation and the two it replaces - and the car it names finds the contract waiting
        /// the next time it plugs in.
        /// </summary>
        [Test]
        public async Task Naming_the_vehicle_is_what_files_the_contract_in_the_pool()
        {

            var signed    = await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle),
                                                                      PCID: pcid);

            Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());
            Assert.That(signed.Data!.PCID, Is.EqualTo(pcid));

            // All the way through: the car plugs in at a charging station and gets what the
            // provisioning service signed a moment ago.
            var installed = await ChargePointOperator().GetSignedContractData(
                                      TestContractDataCodec.EncodeInstallationRequest(vehicle)
                                  );

            Assert.That(installed.IsSuccess,  Is.True, installed.Error?.ToString());

            Assert.Multiple(() => {
                Assert.That(installed.Data!.Installed,  Is.True);
                Assert.That(installed.Data.EMAId,       Is.EqualTo(emaId));
            });

        }

        #endregion

        #region What_comes_back_is_signed_by_the_certificate_the_service_publishes()

        /// <summary>
        /// A vehicle checks two things about contract data: that the signature is genuine, and
        /// that the certificate it was made under chains to a V2G root the car trusts. Both are
        /// checked here, against the signer the service publishes for anybody to look up.
        /// </summary>
        [Test]
        public async Task What_comes_back_is_signed_by_the_certificate_the_service_publishes()
        {

            var signed = await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle));

            Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());

            Assert.That(TestContractDataCodec.VerifySignedContractData(signed.Data!.SignedData,
                                                                       out var signerCertificate,
                                                                       out var why),
                        Is.True, why);

            var published = await MobilityOperator().GetAllCpsSigners();

            Assert.That(published.IsSuccess,  Is.True, published.Error?.ToString());

            var signer    = published.Data!.First();

            Assert.Multiple(() => {

                Assert.That(signerCertificate!.SHA256Fingerprint,
                            Is.EqualTo(cpsSigner.Certificate.SHA256Fingerprint));

                Assert.That(signer.Certificate.SHA256Fingerprint,
                            Is.EqualTo(signerCertificate.SHA256Fingerprint),
                            "The published signer is the one that signed.");

                // And the path from it to a root the ecosystem admitted.
                Assert.That(PnCChainValidator.Validate(signerCertificate,
                                                       [ signer.SubCA2Certificate!, signer.SubCA1Certificate! ],
                                                       [ pki.V2GRoot.Certificate ]).IsValid,
                            Is.True);

            });

        }

        #endregion

        #region The_contract_it_signed_still_only_opens_for_the_car_it_was_wrapped_for()

        /// <summary>
        /// The provisioning service never sees the contract's private key in the clear and does
        /// not need to: it signs around it. What it signed still unwraps for exactly one car.
        /// </summary>
        [Test]
        public async Task The_contract_it_signed_still_only_opens_for_the_car_it_was_wrapped_for()
        {

            var signed       = await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle),
                                                                         PCID: pcid);

            Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());

            var contractData = Read(signed.Data!.SignedData);

            var unwrapped    = ContractKeyCrypto.Unwrap(
                                   new WrappedContractKey(contractData.ContractSignatureEncryptedPrivateKey,
                                                          contractData.DHPublicKey),
                                   vehicle.PrivateKey,
                                   vehicle.Certificate,
                                   contractData.ContractCertificate
                               );

            var otherCar     = pki.IssueProvisioningCertificate(pcid2);

            Assert.Multiple(() => {

                Assert.That(unwrapped,              Is.Not.Empty);
                Assert.That(contractData.Contract,  Is.EqualTo(emaId));

                Assert.That(() => ContractKeyCrypto.Unwrap(
                                      new WrappedContractKey(contractData.ContractSignatureEncryptedPrivateKey,
                                                             contractData.DHPublicKey),
                                      otherCar.PrivateKey,
                                      otherCar.Certificate,
                                      contractData.ContractCertificate),
                            Throws.InstanceOf<CryptographicException>());

            });

        }

        #endregion


        #region A_contract_already_filed_for_one_car_cannot_be_filed_for_another()

        /// <summary>
        /// A contract belongs to one car. Letting a second one claim an EMAID already in use
        /// would take the contract away from the first, which nobody asked for.
        /// </summary>
        [Test]
        public async Task A_contract_already_filed_for_one_car_cannot_be_filed_for_another()
        {

            await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle), PCID: pcid);

            var otherCar = pki.IssueProvisioningCertificate(pcid2);

            var again    = await MobilityOperator().SignContractData(OwnContractData(emaId, otherCar),
                                                                     PCID: pcid2);

            Assert.Multiple(() => {

                Assert.That(again.IsSuccess,       Is.False);
                Assert.That(again.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(again.Error?.ErrorMessages,
                            Does.Contain("Invalid Tupple - EMAID is already used by other PCID."));

            });

        }

        #endregion

        #region A_contract_that_anchors_nowhere_this_ecosystem_knows_is_not_signed()

        /// <summary>
        /// The signature is what makes a contract acceptable, so it is not given to a chain that
        /// reaches no root this ecosystem has admitted. Signing that would be this service
        /// vouching for an authority nobody here has any reason to believe.
        /// </summary>
        [Test]
        public async Task A_contract_that_anchors_nowhere_this_ecosystem_knows_is_not_signed()
        {

            // The operator's own root, withdrawn from the pool after the contract was issued
            // under it.
            foreach (var rootCertificate in await rcpAPI.Store.GetAll(RootCertificateType.MO))
                if (rootCertificate.Id.HasValue)
                    await rcpAPI.Store.Remove(rootCertificate.Id.Value);

            var signed = await MobilityOperator().SignContractData(OwnContractData(emaId, vehicle));

            Assert.Multiple(() => {
                Assert.That(signed.IsSuccess,       Is.False);
                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
            });

        }

        #endregion

        #region An_EMAID_that_contradicts_the_contract_certificate_is_refused()

        /// <summary>
        /// The specification says the EMAID has to fit the common name of the contract
        /// certificate. Where a request states both and they disagree, one of them is a mistake,
        /// and signing either would make it permanent.
        /// </summary>
        [Test]
        public async Task An_EMAID_that_contradicts_the_contract_certificate_is_refused()
        {

            var body     = new SignedContractDataRequest(
                               OwnContractData(emaId, vehicle),
                               EMAId: emaId2
                           ).ToJSON();

            // The typed client derives the EMAID from the certificate, so this one has to be
            // written by hand to disagree with it at all.
            body["emaid"] = emaId2.ToString();

            var response = await new RawOPCPClient(baseURL, TokenFor([ OPCPRole.MO ], null, [ emaId.ProviderId ])).SendRaw(
                                     HTTPMethod.PUT,
                                     $"{CPS_HTTPClient.URLPrefix}/contractData/signed",
                                     body
                                 );

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));

        }

        #endregion

        #region Naming_a_root_this_service_cannot_sign_under_is_refused()

        /// <summary>
        /// An operator that asks for a particular V2G root is saying which of its cars have to be
        /// able to verify the result. Signing under a different one instead would produce contract
        /// data those cars reject, so the request is refused rather than quietly answered.
        /// </summary>
        [Test]
        public async Task Naming_a_root_this_service_cannot_sign_under_is_refused()
        {

            var signed = await MobilityOperator().SignContractData(
                                   OwnContractData(emaId, vehicle),
                                   CpsV2GRootCertificateFingerprint: pki.UntrustedRoot.Certificate.SHA256Fingerprint
                               );

            Assert.Multiple(() => {
                Assert.That(signed.IsSuccess,       Is.False);
                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
            });

        }

        #endregion


        #region The_deprecated_operation_that_only_signs_still_works()

        /// <summary>
        /// Deprecated by the specification and still operated, so still implemented - with the
        /// nested contract data it takes, and answering 200 rather than 201 because it created
        /// nothing.
        /// </summary>
        [Test]
        public async Task The_deprecated_operation_that_only_signs_still_works()
        {

#pragma warning disable CS0618 // Deprecated on purpose: this test is what says it still works.
            var signed = await MobilityOperator().CreateSignedContractData(
                                   new SignedContractDataRequest(
                                       OwnContractData(emaId, vehicle),
                                       PCID: pcid
                                   ));
#pragma warning restore CS0618

            Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());

            Assert.Multiple(() => {
                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(signed.Data!.EMAId,     Is.EqualTo(emaId));
            });

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty,
                        "This one never files anything, even with a PCID.");

        }

        #endregion

        #region The_deprecated_operation_that_signs_and_files_still_works()

        /// <summary>
        /// Its replacement does the same thing when the request names a vehicle, and answers with
        /// the signature rather than with an empty body.
        /// </summary>
        [Test]
        public async Task The_deprecated_operation_that_signs_and_files_still_works()
        {

#pragma warning disable CS0618 // Deprecated on purpose: this test is what says it still works.
            var forwarded = await MobilityOperator().CreateAndForwardSignedContractData(
                                      new SignedContractDataRequest(
                                          OwnContractData(emaId, vehicle),
                                          PCID: pcid
                                      ));
#pragma warning restore CS0618

            Assert.That(forwarded.IsSuccess,  Is.True, forwarded.Error?.ToString());

            var filed = (await ccpAPI.Store.Get(emaId)).SingleOrDefault();

            Assert.Multiple(() => {
                Assert.That(forwarded.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Created));
                Assert.That(filed,                     Is.Not.Null);
                Assert.That(filed!.PCID,               Is.EqualTo(pcid));
            });

        }

        #endregion

        #region The_deprecated_operations_read_the_nested_contract_data()

        /// <summary>
        /// The shape they take is the older one, with the certificates nested inside a
        /// contractSignatureCertChain and the sub-CAs listed deepest first. Sent by hand, because
        /// what is being tested is that the wire form is understood.
        /// </summary>
        [Test]
        public async Task The_deprecated_operations_read_the_nested_contract_data()
        {

            var body     = new SignedContractDataRequest(
                               OwnContractData(emaId, vehicle),
                               PCID: pcid
                           ).ToJSON(Nested: true);

            Assert.That(body["contractData"]?["contractSignatureCertChain"],  Is.Not.Null,
                        "The deprecated shape nests the chain.");

            var response = await new RawOPCPClient(baseURL, TokenFor([ OPCPRole.MO ], null, [ emaId.ProviderId ])).SendRaw(
                                     HTTPMethod.PUT,
                                     $"{CPS_HTTPClient.URLPrefix}/signedContractData",
                                     body
                                 );

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));

        }

        #endregion


        #region An_operator_has_its_contract_signed_under_every_root_its_cars_know()

        /// <summary>
        /// Signing the same contract again under another V2G root adds to what the pool has, and
        /// does not renew the contract.
        /// </summary>
        [Test]
        public async Task An_operator_has_its_contract_signed_under_every_root_its_cars_know()
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere");
            var pool       = new InMemoryContractDataStore();
            var server     = await HTTPServer.StartNew();

            try
            {

                _ = new CPS_HTTPAPI(server,
                                    new InMemoryCpsSignerStore(cpsSigner, elsewhere.IssueCPSSigningCertificate()),
                                    ContractCertificatePool:  pool,
                                    AccessTokenValidator:     tokenIssuer);

                var mobilityOperator = new CPS_HTTPClient(
                                           URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                                           TokenFor([ OPCPRole.MO, OPCPRole.MO_ExternalPKI ], null, [ emaId.ProviderId ])
                                       );

                var contract         = OwnContractData(emaId, vehicle);
                var roots            = new[] { pki, elsewhere }.Select(each => each.V2GRoot.Certificate.SHA256Fingerprint).ToArray();

                foreach (var root in roots)
                {
                    var signed = await mobilityOperator.SignContractData(contract, PCID: pcid, CpsV2GRootCertificateFingerprint: root);
                    Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());
                }

                var held             = (await pool.Get(emaId)).Single();

                Assert.Multiple(() => {

                    Assert.That(held.ContractCertificate,   Is.EqualTo(contract.ContractCertificate));
                    Assert.That(held.Signatures.Select(signature => signature.CpsV2GRootCertificateFingerprint),
                                Is.EquivalentTo(roots));

                    foreach (var signature in held.Signatures)
                        Assert.That(Read(signature.SignedContractDataXML).ContractCertificate,  Is.EqualTo(contract.ContractCertificate));

                });

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region An_operator_without_a_PKI_of_its_own_only_describes_the_contract()

        /// <summary>
        /// The other half of the service, and the only place in the protocol where all three
        /// pools meet: the car comes from the provisioning certificate pool, the contract
        /// certificate is issued here under the V2G root, and the result goes into the contract
        /// certificate pool - from where that car collects it the next time it plugs in.
        /// </summary>
        [Test]
        public async Task An_operator_without_a_PKI_of_its_own_only_describes_the_contract()
        {

            var generated = await MobilityOperatorWithoutPKI().GenerateSignedContractData(
                                      emaId,
                                      pcid,
                                      DateTimeOffset.UtcNow,
                                      DateTimeOffset.UtcNow.AddYears(1)
                                  );

            Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());
            Assert.That(generated.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Created));

            var filed        = (await ccpAPI.Store.Get(emaId)).SingleOrDefault();

            Assert.That(filed,  Is.Not.Null, "The service filed what it generated.");

            var contractData = Read(filed!.SignedContractDataXML);

            // The car can open it, which is the point: the service wrapped the private key of a
            // certificate it had just issued against the key in the car's own certificate.
            var unwrapped    = ContractKeyCrypto.Unwrap(
                                   new WrappedContractKey(contractData.ContractSignatureEncryptedPrivateKey,
                                                          contractData.DHPublicKey),
                                   vehicle.PrivateKey,
                                   vehicle.Certificate,
                                   contractData.ContractCertificate
                               );

            Assert.Multiple(() => {

                Assert.That(unwrapped,                                    Is.Not.Empty);
                Assert.That(contractData.ContractCertificate.CommonName,  Is.EqualTo(emaId.ToString()));

                // Issued under the mobility operator authority below the V2G root, which is what
                // makes it verifiable by a car that knows nothing about this operator.
                Assert.That(PnCChainValidator.ValidateContractCertificate(contractData.ContractCertificate,
                                                                          contractData.SubCAs,
                                                                          [ pki.V2GRoot.Certificate ],
                                                                          emaId).IsValid,
                            Is.True);

                // Checked to the day rather than to the second: the certificate factory reads
                // its own clock and shifts both boundaries by the local UTC offset, so the exact
                // instant is not this library's to promise. What is promised is that the
                // certificate follows the contract instead of some default lifetime.
                Assert.That(contractData.ContractCertificate.NotAfter,
                            Is.EqualTo(DateTimeOffset.UtcNow.AddYears(1)).Within(TimeSpan.FromDays(1)),
                            "The certificate expires with the contract.");

            });

        }

        #endregion

        #region A_generated_contract_reaches_the_car_that_plugs_in()

        /// <summary>
        /// The same thing from the charging station's side, which is the only side that matters.
        /// </summary>
        [Test]
        public async Task A_generated_contract_reaches_the_car_that_plugs_in()
        {

            await MobilityOperatorWithoutPKI().GenerateSignedContractData(
                      emaId,
                      pcid,
                      DateTimeOffset.UtcNow,
                      DateTimeOffset.UtcNow.AddYears(1)
                  );

            var installed = await ChargePointOperator().GetSignedContractData(
                                      TestContractDataCodec.EncodeInstallationRequest(vehicle)
                                  );

            Assert.That(installed.IsSuccess,  Is.True, installed.Error?.ToString());

            Assert.Multiple(() => {
                Assert.That(installed.Data!.Installed,  Is.True);
                Assert.That(installed.Data.EMAId,       Is.EqualTo(emaId));
            });

        }

        #endregion

        #region Generating_for_a_vehicle_the_ecosystem_does_not_know_is_refused()

        /// <summary>
        /// There is nothing to wrap the contract's private key against, so there is no contract
        /// to be had.
        /// </summary>
        [Test]
        public async Task Generating_for_a_vehicle_the_ecosystem_does_not_know_is_refused()
        {

            var generated = await MobilityOperatorWithoutPKI().GenerateSignedContractData(
                                      emaId,
                                      pcid2,
                                      DateTimeOffset.UtcNow,
                                      DateTimeOffset.UtcNow.AddYears(1)
                                  );

            Assert.Multiple(() => {

                Assert.That(generated.IsSuccess,       Is.False);
                Assert.That(generated.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(generated.Error?.ErrorMessages,
                            Does.Contain("The OEM provisioning certificate with the given PCID is not available."));

            });

        }

        #endregion

        #region A_contract_that_has_already_ended_is_refused()

        /// <summary>
        /// The specification's own words for it.
        /// </summary>
        [Test]
        public async Task A_contract_that_has_already_ended_is_refused()
        {

            var generated = await MobilityOperatorWithoutPKI().GenerateSignedContractData(
                                      emaId,
                                      pcid,
                                      DateTimeOffset.UtcNow.AddYears(-2),
                                      DateTimeOffset.UtcNow.AddYears(-1)
                                  );

            Assert.Multiple(() => {

                Assert.That(generated.IsSuccess,       Is.False);
                Assert.That(generated.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(generated.Error?.ErrorMessages,
                            Does.Contain("The given contractEnds date is in the past."));

            });

        }

        #endregion

        #region An_operator_that_names_no_root_gets_its_contract_signed_under_all_of_them()

        /// <summary>
        /// Every car the service can sign for finds the contract, and the operator did not have to
        /// know which roots those are. It is announced once, and complete.
        /// </summary>
        [Test]
        public async Task An_operator_that_names_no_root_gets_its_contract_signed_under_all_of_them()
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere");
            var roots      = new[] { pki.V2GRoot.Certificate, elsewhere.V2GRoot.Certificate };
            var announced  = new List<Int32>();

            await rcpAPI.Store.Add(new RootCertificate(RootCertificateType.V2G, elsewhere.V2GRoot.Certificate));

            await WithSigners([ cpsSigner, elsewhere.IssueCPSSigningCertificate() ], async (service, mobilityOperator) => {

                service.OnContractStored += (contract, _) => {
                    announced.Add(contract.Signatures.Count);
                    return Task.CompletedTask;
                };

                var generated = await mobilityOperator.GenerateSignedContractData(emaId, pcid,
                                                                                  DateTimeOffset.UtcNow,
                                                                                  DateTimeOffset.UtcNow.AddYears(1));

                Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            });

            Assert.That(announced,  Is.EqualTo(new[] { 2 }));

            foreach (var root in roots)
            {

                var installed = await ChargePointOperator().GetSignedContractData(
                                          TestContractDataCodec.EncodeInstallationRequest(vehicle, [ V2GRootCertificateId.From(root) ])
                                      );

                Assert.That(installed.Data?.Installed,                          Is.True, installed.Error?.ToString());
                Assert.That(installed.Data!.CpsV2GRootCertificateFingerprint,   Is.EqualTo(root.SHA256Fingerprint));

            }

            var held = (await ccpAPI.Store.Get(emaId)).SingleOrDefault();

            Assert.Multiple(() => {

                Assert.That(held!.CpsV2GRootCertificateFingerprint,  Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint),
                            "The signer this service prefers comes first.");

                // Each signature is by who is said to have made it, and all are about one certificate.
                foreach (var signature in held.Signatures)
                {
                    Assert.That(Read(signature.SignedContractDataXML).ContractCertificate,  Is.EqualTo(held.ContractCertificate));
                    Assert.That(new TestContractDataCodec().TryReadSigner(signature.SignedContractDataXML, out var signer, out var subCAs, out var why),  Is.True, why);
                    Assert.That(PnCChainValidator.ValidateContractDataSigner(signer!, subCAs!, roots).Anchor?.SHA256Fingerprint,
                                Is.EqualTo(signature.CpsV2GRootCertificateFingerprint));
                }

            });

        }

        #endregion

        #region An_operator_that_names_a_root_gets_that_one_only()

        [Test]
        public async Task An_operator_that_names_a_root_gets_that_one_only()
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere");
            var there      = elsewhere.V2GRoot.Certificate.SHA256Fingerprint;

            await WithSigners([ cpsSigner, elsewhere.IssueCPSSigningCertificate() ], async (_, mobilityOperator) => {

                var generated = await mobilityOperator.GenerateSignedContractData(emaId, pcid,
                                                                                  DateTimeOffset.UtcNow,
                                                                                  DateTimeOffset.UtcNow.AddYears(1),
                                                                                  CpsV2GRootCertificateFingerprint: there);

                Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            });

            Assert.That((await ccpAPI.Store.Get(emaId)).Single().Signatures.Select(signature => signature.CpsV2GRootCertificateFingerprint),
                        Is.EqualTo(new[] { there }));

        }

        #endregion

        #region Signers_no_car_would_accept_are_left_out()

        /// <summary>
        /// One that has expired and one that is no provisioning service, both ahead of the good
        /// one. Without the good one there is no contract, rather than a useless one.
        /// </summary>
        [Test]
        public async Task Signers_no_car_would_accept_are_left_out()
        {

            var expired    = new PnCTestPKI(Name: "Expired").IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1));
            var station    = new PnCTestPKI(Name: "Station").IssueSECCCertificate("DE*ICE*E45B*78C");

            Task<OPCPResponse> Generate(CPS_HTTPClient MobilityOperator)
                => MobilityOperator.GenerateSignedContractData(emaId, pcid, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

            foreach (var useless in new[] { new[] { expired }, [ station ], [ station, expired ] })
                await WithSigners(useless, async (_, mobilityOperator) => {
                    Assert.That((await Generate(mobilityOperator)).HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.InternalServerError));
                    Assert.That(await ccpAPI.Store.Get(emaId),                      Is.Empty);
                });

            await WithSigners([ station, expired, cpsSigner ], async (_, mobilityOperator) => {
                var generated = await Generate(mobilityOperator);
                Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());
            });

            Assert.That((await ccpAPI.Store.Get(emaId)).Single().Signatures.Select(signature => signature.CpsV2GRootCertificateFingerprint),
                        Is.EqualTo(new[] { pki.V2GRoot.Certificate.SHA256Fingerprint }));

        }

        #endregion

        #region Skipped_signers_are_reported_with_their_root_and_the_reason()

        /// <summary>
        /// The operator gets its contract and is not told that some cars will not. This is how the
        /// service finds out, whether or not there is a contract in the end.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task Skipped_signers_are_reported_with_their_root_and_the_reason(Boolean WithAGoodOne)
        {

            var expired    = new PnCTestPKI(Name: "Expired").IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1));
            var station    = new PnCTestPKI(Name: "Station").IssueSECCCertificate("DE*ICE*E45B*78C");
            var skipped    = new List<SkippedSigner>();

            await WithSigners(WithAGoodOne ? [ expired, station, cpsSigner ] : [ expired, station ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += signer => {
                    skipped.Add(signer);
                    return Task.CompletedTask;
                };

                var generated = await mobilityOperator.GenerateSignedContractData(emaId, pcid, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

                Assert.That(generated.IsSuccess,  Is.EqualTo(WithAGoodOne), generated.Error?.ToString());

            });

            Assert.Multiple(() => {

                Assert.That(skipped.Select(signer => (signer.Certificate, signer.V2GRoot, signer.Reason)),
                            Is.EqualTo(new[] {
                                (expired.Certificate, expired.Root.Certificate, SkippedSignerReason.Expired),
                                (station.Certificate, station.Root.Certificate, SkippedSignerReason.NotAProvisioningService)
                            }));

                Assert.That(skipped.Select(signer => signer.EMAId),        Is.All.EqualTo(emaId));
                Assert.That(skipped.Select(signer => signer.Description),  Is.All.Not.Empty);

            });

        }

        #endregion

        #region A_service_never_signs_outside_the_validity_of_its_certificate()

        /// <summary>
        /// Not even when the operator asks for that very root. It gets an error and the reason,
        /// rather than a contract no car accepts.
        /// </summary>
        [Test]
        public async Task A_service_never_signs_outside_the_validity_of_its_certificate([Values] Boolean  Expired,
                                                                                        [Values] Boolean  Generate,
                                                                                        [Values] Boolean  NameTheRoot)
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere");
            var useless    = Expired
                                 ? elsewhere.IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1))
                                 : NotYetValid(elsewhere);
            var root       = NameTheRoot ? elsewhere.V2GRoot.Certificate.SHA256Fingerprint : null;
            var reasons    = new List<SkippedSignerReason>();

            // With the root named, a good certificate under another one is no way out.
            await WithSigners(NameTheRoot ? [ useless, cpsSigner ] : [ useless ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += signer => {
                    reasons.Add(signer.Reason);
                    return Task.CompletedTask;
                };

                var (status, error) = await Ask(mobilityOperator, Generate, root);

                Assert.Multiple(() => {
                    Assert.That(status,   Is.EqualTo(HTTPStatusCode.InternalServerError));
                    Assert.That(error,    Does.Contain(Expired ? "expired at" : "is not valid before"));
                    Assert.That(reasons,  Is.EqualTo(new[] { Expired ? SkippedSignerReason.Expired : SkippedSignerReason.NotYetValid }));
                });

            });

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty);

        }

        #endregion

        #region A_replaced_certificate_is_used_while_the_old_one_is_still_there()

        [Test]
        public async Task A_replaced_certificate_is_used_while_the_old_one_is_still_there([Values] Boolean  Generate,
                                                                                          [Values] Boolean  NameTheRoot)
        {

            var expired  = pki.IssueCPSSigningCertificate("The one before", TimeSpan.FromMilliseconds(1));
            var root     = pki.V2GRoot.Certificate.SHA256Fingerprint;

            await WithSigners([ expired, cpsSigner ], async (_, mobilityOperator) => {
                var (status, error) = await Ask(mobilityOperator, Generate, NameTheRoot ? root : null);
                Assert.That(status,  Is.EqualTo(HTTPStatusCode.Created), error);
            });

            var held     = (await ccpAPI.Store.Get(emaId)).SingleOrDefault();

            Assert.That(new TestContractDataCodec().TryReadSigner(held!.SignedContractDataXML, out var signer, out _, out var why),  Is.True, why);
            Assert.That(signer,                                 Is.EqualTo(cpsSigner.Certificate));
            Assert.That(held.CpsV2GRootCertificateFingerprint,  Is.EqualTo(root));

        }

        #endregion

        #region An_operator_that_names_no_root_gets_a_signature_that_is_good()

        /// <summary>
        /// The service decides which root to sign under, so it does not decide for one it has only
        /// an expired certificate for. The answer says which it was.
        /// </summary>
        [Test]
        public async Task An_operator_that_names_no_root_gets_a_signature_that_is_good()
        {

            var expired  = new PnCTestPKI(Name: "Expired").IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1));
            var skipped  = new List<SkippedSigner>();

            await WithSigners([ expired, cpsSigner ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += signer => {
                    skipped.Add(signer);
                    return Task.CompletedTask;
                };

                var signed = await mobilityOperator.SignContractData(OwnContractData(emaId, vehicle), PCID: pcid);

                Assert.That(signed.IsSuccess,  Is.True, signed.Error?.ToString());
                Assert.That(signed.Data!.CpsV2GRootCertificateFingerprint,  Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint));

            });

            Assert.That(skipped.Select(signer => signer.Certificate),  Is.EqualTo(new[] { expired.Certificate }));

        }

        #endregion

        #region A_service_never_signs_under_an_authority_that_has_expired(Level, Generate)

        /// <summary>
        /// The certificate it signs with is good, but a vehicle looks at everything above it, too.
        /// </summary>
        [Test]
        public async Task A_service_never_signs_under_an_authority_that_has_expired([Values(1, 2, 3)] Int32    Level,
                                                                                    [Values]          Boolean  Generate)
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere").IssueCPSSigningCertificate();
            var useless    = WithExpiredAuthority(elsewhere, Level);
            var authority  = elsewhere.Chain.ElementAt(Level).CommonName;
            var skipped    = new List<SkippedSigner>();

            Func<SkippedSigner, Task> remember = signer => {
                skipped.Add(signer);
                return Task.CompletedTask;
            };

            await WithSigners([ useless ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += remember;

                var (status, error) = await Ask(mobilityOperator, Generate, null);

                Assert.Multiple(() => {
                    Assert.That(status,  Is.EqualTo(HTTPStatusCode.InternalServerError));
                    Assert.That(error,   Does.Contain($"'{authority}'").And.Contain("expired at"));
                });

            });

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty);

            // With another one the operator gets its contract, under the root of that one.
            await WithSigners([ useless, cpsSigner ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += remember;

                var (status, error) = await Ask(mobilityOperator, Generate, null);

                Assert.That(status,  Is.EqualTo(HTTPStatusCode.Created), error);

            });

            Assert.Multiple(async () => {

                Assert.That((await ccpAPI.Store.Get(emaId)).Single().Signatures.Select(signature => signature.CpsV2GRootCertificateFingerprint),
                            Is.EqualTo(new[] { pki.V2GRoot.Certificate.SHA256Fingerprint }));

                Assert.That(skipped.Select(signer => (signer.Certificate, signer.Reason)),
                            Is.EqualTo(Enumerable.Repeat((useless.Certificate, SkippedSignerReason.Expired), 2)));

            });

        }

        #endregion

        #region A_service_never_signs_with_or_under_a_certificate_that_was_revoked(Level, Generate)

        /// <summary>
        /// Its own certificate or that of an authority above it: the responder of whoever issued it
        /// says so.
        /// </summary>
        [Test]
        public async Task A_service_never_signs_with_or_under_a_certificate_that_was_revoked([Values(0, 1, 2)] Int32    Level,
                                                                                             [Values]          Boolean  Generate)
        {

            var certificate  = cpsSigner.Chain.ElementAt(Level);
            var reasons      = new List<SkippedSignerReason>();
            var notChecked   = 0;

            async Task Expect(HTTPStatusCode ExpectedStatus, String? ExpectedError)
                => await WithSigners([ cpsSigner ], async (service, mobilityOperator) => {

                       service.OnSignerSkipped   += signer => { reasons.Add(signer.Reason); return Task.CompletedTask; };
                       service.OnSignerUnchecked += _      => { notChecked++;               return Task.CompletedTask; };

                       var (status, error) = await Ask(mobilityOperator, Generate, null);

                       Assert.That(status,  Is.EqualTo(ExpectedStatus), error);

                       if (ExpectedError is not null)
                           Assert.That(error,  Does.Contain(ExpectedError));

                   }, CheckRevocation);

            cpsResponders[Level].Revoke(certificate);

            try
            {

                await Expect(HTTPStatusCode.InternalServerError, "has been revoked");

                Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty);
                Assert.That(reasons,                        Is.EqualTo(new[] { SkippedSignerReason.Revoked }));

            }
            finally
            {
                cpsResponders[Level].Unrevoke(certificate);
            }

            await Expect(HTTPStatusCode.Created, null);

            Assert.That(reasons,     Has.Count.EqualTo(1));
            Assert.That(notChecked,  Is.Zero);

        }

        #endregion

        #region A_responder_that_is_down_does_not_stop_the_service(What)

        /// <summary>
        /// Otherwise nobody would get a contract until it is back. But somebody has to know, as the
        /// check may never have worked.
        /// </summary>
        [TestCase("says that it does not know")]
        [TestCase("fails")]
        [TestCase("never answers")]
        public async Task A_responder_that_is_down_does_not_stop_the_service(String What)
        {

            var notChecked = new List<UncheckedSigner>();

            // Only the one that is asked about the authority below the root.
            Task<OCSPResult> Check(PnCCertificate Certificate, PnCCertificate Issuer, CancellationToken CancellationToken)

                => Certificate != pki.CPSSubCA1.Certificate
                       ? Task.FromResult(OCSPResult.Good())
                       : What switch {
                             "fails"          => throw new InvalidOperationException("The responder is on fire."),
                             "never answers"  => new TaskCompletionSource<OCSPResult>().Task,
                             _                => Task.FromResult(OCSPResult.Unknown("Never heard of it."))
                         };

            await WithSigners([ cpsSigner ], async (service, mobilityOperator) => {

                service.OnSignerUnchecked += signer => {
                    notChecked.Add(signer);
                    return Task.CompletedTask;
                };

                var (status, error) = await Ask(mobilityOperator, true, null);

                Assert.That(status,  Is.EqualTo(HTTPStatusCode.Created), error);

            }, Check);

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Not.Empty);

            Assert.That(notChecked.Select(signer => (signer.Certificate, signer.Unchecked, signer.EMAId)),
                        Is.EqualTo(new[] { (cpsSigner.Certificate, pki.CPSSubCA1.Certificate, emaId) }));

        }

        #endregion

        #region (private) Ask(MobilityOperator, Generate, Root), NotYetValid(PKI), WithExpiredAuthority(Signer, Level)

        /// <summary>
        /// Have a contract generated, or one of the operator's own signed.
        /// </summary>
        private async Task<(HTTPStatusCode? Status, String? Error)> Ask(CPS_HTTPClient  MobilityOperator,
                                                                        Boolean         Generate,
                                                                        String?         Root)
        {

            if (Generate)
            {

                var generated = await MobilityOperator.GenerateSignedContractData(emaId, pcid,
                                                                                  DateTimeOffset.UtcNow,
                                                                                  DateTimeOffset.UtcNow.AddYears(1),
                                                                                  CpsV2GRootCertificateFingerprint: Root);

                return (generated.HTTPStatusCode, generated.Error?.ToString());

            }

            var signed = await MobilityOperator.SignContractData(OwnContractData(emaId, vehicle),
                                                                 PCID:                              pcid,
                                                                 CpsV2GRootCertificateFingerprint:  Root);

            return (signed.HTTPStatusCode, signed.Error?.ToString());

        }

        /// <summary>
        /// A signing certificate that becomes valid tomorrow. A PKI here has no way to issue one.
        /// </summary>
        private static IssuedCertificate NotYetValid(PnCTestPKI PKI)
        {

            var today = PKI.IssueCPSSigningCertificate();

            return new IssuedCertificate(
                       Again(today, DateTime.UtcNow.AddDays(1), DateTime.UtcNow.AddDays(30)),
                       today.KeyPair,
                       today.Issuer
                   );

        }

        /// <summary>
        /// The same signing certificate, but the authority that many levels above it expired yesterday.
        /// A PKI here has no way to do that either: what it issues never outlives its issuer.
        /// </summary>
        private static IssuedCertificate WithExpiredAuthority(IssuedCertificate  Signer,
                                                              Int32              Level)

            => Level == 0
                   ? new IssuedCertificate(Again(Signer, DateTime.UtcNow.AddDays(-30), DateTime.UtcNow.AddDays(-1)),
                                           Signer.KeyPair,
                                           Signer.Issuer)
                   : new IssuedCertificate(Signer.Certificate,
                                           Signer.KeyPair,
                                           WithExpiredAuthority(Signer.Issuer!, Level - 1));

        /// <summary>
        /// Issue a certificate for the same name and key again, with another validity.
        /// </summary>
        private static PnCCertificate Again(IssuedCertificate  Issued,
                                            DateTime           NotBefore,
                                            DateTime           NotAfter)
        {

            var template   = new Org.BouncyCastle.X509.X509Certificate(Issued.Certificate.DER);
            var generator  = new Org.BouncyCastle.X509.X509V3CertificateGenerator();

            generator.SetSerialNumber(template.SerialNumber.Add(Org.BouncyCastle.Math.BigInteger.One));
            generator.SetIssuerDN    (template.IssuerDN);
            generator.SetSubjectDN   (template.SubjectDN);
            generator.SetPublicKey   (Issued.PublicKey);
            generator.SetNotBefore   (NotBefore);
            generator.SetNotAfter    (NotAfter);

            return PnCCertificate.From(
                       generator.Generate(
                           new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256withECDSA", (Issued.Issuer ?? Issued).PrivateKey)
                       )
                   );

        }

        #endregion

        #region Nothing_is_reported_when_no_signer_was_skipped()

        /// <summary>
        /// Neither when all of them signed, nor when the operator asked for a root whose
        /// certificate is good.
        /// </summary>
        [Test]
        public async Task Nothing_is_reported_when_no_signer_was_skipped()
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere").IssueCPSSigningCertificate();
            var expired    = new PnCTestPKI(Name: "Expired").  IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1));
            var skipped    = 0;

            async Task Generate(IssuedCertificate[] Signers, String? Root)
                => await WithSigners(Signers, async (service, mobilityOperator) => {

                       service.OnSignerSkipped += _ => {
                           skipped++;
                           return Task.CompletedTask;
                       };

                       var generated = await mobilityOperator.GenerateSignedContractData(emaId, pcid,
                                                                                         DateTimeOffset.UtcNow,
                                                                                         DateTimeOffset.UtcNow.AddYears(1),
                                                                                         CpsV2GRootCertificateFingerprint: Root);

                       Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

                   });

            await Generate([ cpsSigner, elsewhere ], null);
            await Generate([ cpsSigner, expired   ], pki.V2GRoot.Certificate.SHA256Fingerprint);

            Assert.That(skipped,  Is.Zero);

        }

        #endregion

        #region An_alarm_that_fails_does_not_cost_the_contract()

        [Test]
        public async Task An_alarm_that_fails_does_not_cost_the_contract()
        {

            var expired = new PnCTestPKI(Name: "Expired").IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1));

            await WithSigners([ expired, cpsSigner ], async (service, mobilityOperator) => {

                service.OnSignerSkipped += _ => throw new InvalidOperationException("The pager is out of battery.");

                var generated = await mobilityOperator.GenerateSignedContractData(emaId, pcid, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

                Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            });

            Assert.That(await ccpAPI.Store.Get(emaId),  Is.Not.Empty);

        }

        #endregion

        #region (private) WithSigners(Signers, Do)

        /// <summary>
        /// Run a provisioning service of its own that signs with the given certificates and files
        /// in the pool of this ecosystem, and an operator that talks to it and may bring its own
        /// contract certificate or have one issued.
        /// </summary>
        private async Task WithSigners(IssuedCertificate[]                       Signers,
                                       Func<CPS_HTTPAPI, CPS_HTTPClient, Task>   Do,
                                       RevocationCheckDelegate?                  RevocationCheck   = null)
        {

            var server = await HTTPServer.StartNew();

            try
            {

                var service = new CPS_HTTPAPI(server,
                                              new InMemoryCpsSignerStore(Signers),
                                              ContractCertificatePool:    ccpAPI.Store,
                                              Vehicles:                   pcpAPI.Store,
                                              ContractCertificateIssuer:  CPS_HTTPAPI.IssuedBy(pki.V2GMOSubCA2),
                                              RevocationCheck:            RevocationCheck,
                                              AccessTokenValidator:       tokenIssuer);

                await Do(service,
                         new CPS_HTTPClient(
                             URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                             TokenFor([ OPCPRole.MO, OPCPRole.MO_ExternalPKI, OPCPRole.MO_V2GPKI ], null, [ emaId.ProviderId ])
                         ));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Generating_the_same_contract_again_renews_it()

        /// <summary>
        /// Calling this again with the same vehicle and contract replaces what was filed before,
        /// which is how a contract is renewed. The car ends up with one contract, under a
        /// certificate it has never seen before.
        /// </summary>
        [Test]
        public async Task Generating_the_same_contract_again_renews_it()
        {

            var operatorWithoutPKI = MobilityOperatorWithoutPKI();

            await operatorWithoutPKI.GenerateSignedContractData(emaId, pcid,
                                                                DateTimeOffset.UtcNow,
                                                                DateTimeOffset.UtcNow.AddMonths(6));

            var first  = Read((await ccpAPI.Store.Get(emaId)).Single().SignedContractDataXML);

            await operatorWithoutPKI.GenerateSignedContractData(emaId, pcid,
                                                                DateTimeOffset.UtcNow,
                                                                DateTimeOffset.UtcNow.AddYears(2));

            var second = Read((await ccpAPI.Store.Get(emaId)).Single().SignedContractDataXML);

            var held   = await ccpAPI.Store.GetByVehicle(pcid);

            Assert.Multiple(() => {

                Assert.That(held,  Has.Exactly(1).Items);

                Assert.That(second.ContractCertificate.SHA256Fingerprint,
                            Is.Not.EqualTo(first.ContractCertificate.SHA256Fingerprint),
                            "A renewal is a new certificate.");

                Assert.That(second.ContractCertificate.NotAfter,
                            Is.GreaterThan(first.ContractCertificate.NotAfter));

            });

        }

        #endregion


        #region The_signers_are_published_at_the_path_the_specification_gives_and_at_the_one_it_meant()

        /// <summary>
        /// This one operation sits outside the version prefix that every other operation of this
        /// service carries. That is the specification's own path and plainly one of its
        /// inconsistencies, so both are served.
        /// </summary>
        [Test]
        public async Task The_signers_are_published_at_the_path_the_specification_gives_and_at_the_one_it_meant()
        {

            var raw        = new RawOPCPClient(baseURL, TokenFor(OPCPRole.CPO));

            var unprefixed = await raw.SendRaw(HTTPMethod.GET, "/cps/signer");
            var prefixed   = await raw.SendRaw(HTTPMethod.GET, "/v1/cps/signer");

            Assert.Multiple(() => {
                Assert.That(unprefixed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(prefixed.  HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));
            });

            var body = JObject.Parse(Encoding.UTF8.GetString(unprefixed.HTTPBody ?? []));

            Assert.That(CPSEnvelope.TryUnwrapMany(body, out var signers, out var why),  Is.True, why);

            var signer = signers!.First();

            Assert.Multiple(() => {

                Assert.That(signers,                                 Has.Exactly(1).Items);
                Assert.That(signer.CpsDistinguishedName,             Is.EqualTo(cpsSigner.Certificate.SubjectName));
                Assert.That(signer.CpsV2GRootCertificateFingerprint, Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint));
                Assert.That(signer.CpsRootDistinguishedName,         Is.EqualTo(pki.V2GRoot.Certificate.SubjectName));

                Assert.That(signer.SubCA1Certificate?.CommonName,     Is.EqualTo(pki.CPSSubCA1.Certificate.CommonName));
                Assert.That(signer.SubCA2Certificate?.CommonName,     Is.EqualTo(pki.CPSSubCA2.Certificate.CommonName));

                Assert.That(signer.ValidTo,                           Is.EqualTo(cpsSigner.Certificate.NotAfter));

                // Nothing here is a secret, and there is nowhere for one to hide: the published
                // shape has no field a private key could travel in.
                Assert.That(body.ToString(),                          Does.Not.Contain("PRIVATE"));

            });

        }

        #endregion

        #region Listing_the_signers_still_needs_a_token()

        /// <summary>
        /// Every role may ask which signers there are. Nobody may ask anonymously.
        /// </summary>
        [Test]
        public async Task Listing_the_signers_still_needs_a_token()
        {

            var response = await new RawOPCPClient(baseURL).SendRaw(HTTPMethod.GET, "/cps/signer");

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Unauthorized));

        }

        #endregion


        #region An_operator_may_only_have_its_own_contracts_signed()

        /// <summary>
        /// A token says which e-mobility providers its holder acts for, and a contract belongs to
        /// exactly one of them.
        /// </summary>
        [Test]
        public async Task An_operator_may_only_have_its_own_contracts_signed()
        {

            var stranger = new CPS_HTTPClient(
                               baseURL,
                               TokenFor([ OPCPRole.MO, OPCPRole.MO_ExternalPKI ],
                                        null,
                                        [ Provider_Id.Parse("DEXYZ") ])
                           );

            var signed   = await stranger.SignContractData(OwnContractData(emaId, vehicle));

            Assert.Multiple(() => {
                Assert.That(signed.IsSuccess,       Is.False);
                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
            });

        }

        #endregion

        #region A_charge_point_operator_has_no_business_here()

        /// <summary>
        /// Signing contracts is a mobility operator's business. A charge point operator may look
        /// up the signers and nothing else.
        /// </summary>
        [Test]
        public async Task A_charge_point_operator_has_no_business_here()
        {

            var signed = await new CPS_HTTPClient(baseURL, TokenFor(OPCPRole.CPO)).
                                   SignContractData(OwnContractData(emaId, vehicle));

            Assert.Multiple(() => {
                Assert.That(signed.IsSuccess,       Is.False);
                Assert.That(signed.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
            });

        }

        #endregion

        #region The_two_paths_are_for_two_different_kinds_of_operator()

        /// <summary>
        /// The rights matrix separates them: an operator with a PKI of its own uses the signing
        /// path, one without uses the generating path, and neither may use the other's.
        /// </summary>
        [Test]
        public async Task The_two_paths_are_for_two_different_kinds_of_operator()
        {

            var withoutPKI = await MobilityOperatorWithoutPKI().SignContractData(OwnContractData(emaId, vehicle));

            var withPKI    = await new CPS_HTTPClient(
                                       baseURL,
                                       TokenFor([ OPCPRole.MO_ExternalPKI ], null, [ emaId.ProviderId ])
                                   ).GenerateSignedContractData(emaId, pcid,
                                                                DateTimeOffset.UtcNow,
                                                                DateTimeOffset.UtcNow.AddYears(1));

            Assert.Multiple(() => {
                Assert.That(withoutPKI.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(withPKI.   HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
            });

        }

        #endregion


        #region A_service_does_not_sign_with_a_certificate_nobody_accepts()

        /// <summary>
        /// A signing certificate that does not say it belongs to a provisioning service is a
        /// mistake in the configuration, and better noticed here than by a car.
        /// </summary>
        [Test]
        public async Task A_service_does_not_sign_with_a_certificate_nobody_accepts()
        {

            async Task<OPCPResponse<SignedContractDataResponse>> SignWith(IssuedCertificate Signer)
            {

                var server = await HTTPServer.StartNew();

                try
                {

                    _ = new CPS_HTTPAPI(server,
                                        new InMemoryCpsSignerStore(Signer),
                                        ContractCertificatePool:  new InMemoryContractDataStore(),
                                        AccessTokenValidator:     tokenIssuer);

                    return await new CPS_HTTPClient(
                                     URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                                     TokenFor([ OPCPRole.MO, OPCPRole.MO_ExternalPKI ], null, [ emaId.ProviderId ])
                                 ).SignContractData(OwnContractData(emaId, vehicle), PCID: pcid);

                }
                finally
                {
                    await server.Stop();
                }

            }

            var refused  = await SignWith(pki.IssueSECCCertificate("DE*ICE*E45B*78C"));
            var signed   = await SignWith(cpsSigner);

            Assert.Multiple(() => {
                Assert.That(refused.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.InternalServerError));
                Assert.That(refused.Error?.FirstMessage,  Does.Contain("not that of a certificate provisioning service"));
                Assert.That(signed.IsSuccess,             Is.True, "Nothing but the certificate is different: " + signed.Error);
            });

        }

        #endregion

        #region A_car_on_another_curve_is_refused_and_not_a_server_error()

        /// <summary>
        /// This service issues contracts on secp256r1, and their keys do not fit into what a car
        /// on another curve expects. Nor does that car have a key for ISO 15118-2.
        /// </summary>
        [Test]
        public async Task A_car_on_another_curve_is_refused_and_not_a_server_error()
        {

            var keyPair  = PKIFactory.GenerateECCKeyPair("secp521r1");

            await pcpAPI.Store.Add(new ProvisioningCertificate(
                                       V2GLeafProfile.Provisioning.Issue(pcid2.ToString(), keyPair.Public, pki.OEMSubCA2, TimeSpan.FromDays(1)),
                                       pki.OEMSubCA1.Certificate,
                                       pki.OEMSubCA2.Certificate));

            Task<OPCPResponse> Generate(XSD_MsgDefNamespace Generation)

                => MobilityOperatorWithoutPKI().GenerateSignedContractData(
                       emaId,
                       pcid2,
                       DateTimeOffset.UtcNow,
                       DateTimeOffset.UtcNow.AddYears(1),
                       Generation
                   );

            var iso2     = await Generate(XSD_MsgDefNamespace.ISO15118_2);
            var iso20    = await Generate(XSD_MsgDefNamespace.ISO15118_20);

            Assert.Multiple(async () => {
                Assert.That(iso2. HTTPStatusCode,            Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(iso2. Error?.FirstMessage,       Does.Contain($"only for '{XSD_MsgDefNamespace.ISO15118_20}'"));
                Assert.That(iso20.HTTPStatusCode,            Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(iso20.Error?.FirstMessage,       Does.Contain("secp521r1"));
                Assert.That(await ccpAPI.Store.Get(emaId),   Is.Empty);
            });

        }

        #endregion

    }

}
