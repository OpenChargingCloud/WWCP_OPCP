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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118.Tests
{

    /// <summary>
    /// A contract on its way through the whole ecosystem and into a vehicle, in the messages vehicles
    /// really speak: issued and signed by the provisioning service, filed in the pool, asked for in
    /// EXI, and opened by a car that has none of our code in it.
    /// </summary>
    [TestFixture("ISO 15118-2")]
    [TestFixture("ISO 15118-20")]
    public class InstallationLifecycleTests(String Generation) : AOPCPEcosystemTests
    {

        #region Data

        private static readonly PCID    pcid   = PCID.  Parse("ECD12345671234567");
        private static readonly EMA_Id  emaId  = EMA_Id.Parse("DEECD123456789");

        private readonly Boolean isISO15118_20 = Generation == "ISO 15118-20";

        private TestVehicle vehicle = null!;

        protected override IContractDataCodec?  Codec
            => new ISO15118ContractDataCodec();

        protected override PnCTestPKI           NewPKI()
            => new (isISO15118_20 ? SignatureAlgorithm.secp521r1 : SignatureAlgorithm.secp256r1);

        protected override XSD_MsgDefNamespace  MsgDefNamespace
            => isISO15118_20 ? XSD_MsgDefNamespace.ISO15118_20 : XSD_MsgDefNamespace.ISO15118_2;


        [SetUp]
        public async Task PublishTheVehicle()
        {

            var provisioning = pki.IssueProvisioningCertificate(pcid);

            vehicle = new TestVehicle(provisioning);

            await SeedRootCertificates();

            await NewPCPClient([ OPCPRole.OEM ], [ WMI.Parse("ECD") ]).AddOEMProvCert(
                      new ProvisioningCertificate(provisioning.Certificate,
                                                  pki.OEMSubCA1.Certificate,
                                                  pki.OEMSubCA2.Certificate));

        }

        [TearDown]
        public Task RemoveContract()
            => TakeOutOfThePool(emaId);


        private CCP_HTTPClient ChargePointOperator()
            => new (baseURL, TokenFor([ OPCPRole.CPO ]));

        private CPS_HTTPClient MobilityOperator()
            => new (baseURL, TokenFor([ OPCPRole.MO_V2GPKI ], null, [ emaId.ProviderId ]));

        private Byte[] Request(PnCCertificate Root)
            => isISO15118_20
                   ? vehicle.Request_20(Root)
                   : vehicle.Request_2 (Root);

        private String Install(Byte[] Response)
            => isISO15118_20
                   ? vehicle.Install_20(Response)
                   : vehicle.Install_2 (Response);

        #endregion


        #region A_contract_makes_it_from_the_operator_into_the_vehicle()

        [Test]
        public async Task A_contract_makes_it_from_the_operator_into_the_vehicle()
        {

            var generated = await MobilityOperator().GenerateSignedContractData(
                                      emaId,
                                      pcid,
                                      DateTimeOffset.UtcNow,
                                      DateTimeOffset.UtcNow.AddYears(1),
                                      MsgDefNamespace
                                  );

            Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            var installed = await ChargePointOperator().GetSignedContractData(Request(pki.V2GRoot.Certificate), MsgDefNamespace);

            Assert.That(installed.IsSuccess,        Is.True, installed.Error?.ToString());
            Assert.That(installed.Data!.Installed,  Is.True);
            Assert.That(EMA_Id.Parse(Install(installed.Data.CertificateInstallationRes)),  Is.EqualTo(emaId));

        }

        #endregion

        #region A_contract_of_another_generation_is_not_offered()

        /// <summary>
        /// The car would get a message it cannot read, and the station relaying it could not tell why.
        /// </summary>
        [Test]
        public async Task A_contract_of_another_generation_is_not_offered()
        {

            var generated = await MobilityOperator().GenerateSignedContractData(
                                      emaId,
                                      pcid,
                                      DateTimeOffset.UtcNow,
                                      DateTimeOffset.UtcNow.AddYears(1),
                                      MsgDefNamespace
                                  );

            Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            // The same vehicle by name, with the key of the other generation, and genuine as well.
            var otherPKI   = new PnCTestPKI(isISO15118_20 ? SignatureAlgorithm.secp256r1 : SignatureAlgorithm.secp521r1, "Other");
            var otherKey   = otherPKI.IssueProvisioningCertificate(pcid);
            var other      = new TestVehicle(otherKey);
            var root       = pki.V2GRoot.Certificate;

            await rcpAPI.Store.Add(new RootCertificate(RootCertificateType.OEM, otherPKI.OEMRoot.Certificate));
            await pcpAPI.Store.Add(new ProvisioningCertificate(otherKey.Certificate,
                                                               otherPKI.OEMSubCA1.Certificate,
                                                               otherPKI.OEMSubCA2.Certificate));

            var installed  = await ChargePointOperator().GetSignedContractData(
                                       isISO15118_20
                                           ? other.Request_2 (root)
                                           : other.Request_20(root)
                                   );

            Assert.That(installed.Data?.Installed,  Is.False, installed.Error?.ToString());

        }

        #endregion

        #region A_car_of_both_generations_gets_a_contract_in_each_of_them()

        /// <summary>
        /// One EMAID, one PCID, two certificates and two contracts, all of them from the same service:
        /// whichever generation the charging station speaks, the car can install one.
        /// </summary>
        [Test]
        public async Task A_car_of_both_generations_gets_a_contract_in_each_of_them()
        {

            var otherPKI     = await AdmitOtherGeneration();
            var otherKey     = otherPKI.IssueProvisioningCertificate(pcid);
            var other        = new TestVehicle(otherKey);
            var otherRoot    = otherPKI.V2GRoot.Certificate;
            var server       = await HTTPServer.StartNew();

            var published    = await NewPCPClient([ OPCPRole.OEM ], [ WMI.Parse("ECD") ]).AddOEMProvCert(
                                         new ProvisioningCertificate(otherKey.Certificate,
                                                                     otherPKI.OEMSubCA1.Certificate,
                                                                     otherPKI.OEMSubCA2.Certificate));

            Assert.That(published.IsSuccess,  Is.True, published.Error?.ToString());

            try
            {

                var service  = new CPS_HTTPAPI(server,
                                               new InMemoryCpsSignerStore(cpsSigner,
                                                                          otherPKI.IssueCPSSigningCertificate()),
                                               Codec:                      Codec,
                                               ContractCertificatePool:    ccpAPI.Store,
                                               Vehicles:                   pcpAPI.Store,
                                               ContractCertificateIssuer:  isISO15118_20
                                                                               ? CPS_HTTPAPI.IssuedBy(otherPKI.V2GMOSubCA2, pki.     V2GMOSubCA2)
                                                                               : CPS_HTTPAPI.IssuedBy(pki.     V2GMOSubCA2, otherPKI.V2GMOSubCA2),
                                               AccessTokenValidator:       tokenIssuer);

                foreach (var generation in new[] { XSD_MsgDefNamespace.ISO15118_2, XSD_MsgDefNamespace.ISO15118_20 })
                {

                    var generated = await new CPS_HTTPClient(
                                              URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                                              TokenFor([ OPCPRole.MO_V2GPKI ], null, [ emaId.ProviderId ])
                                          ).GenerateSignedContractData(
                                              emaId,
                                              pcid,
                                              DateTimeOffset.UtcNow,
                                              DateTimeOffset.UtcNow.AddYears(1),
                                              generation
                                          );

                    Assert.That(generated.IsSuccess,  Is.True, $"{generation}: {generated.Error}");

                }

            }
            finally
            {
                await server.Stop();
            }

            var first        = await ChargePointOperator().GetSignedContractData(Request(pki.V2GRoot.Certificate));

            var second       = await ChargePointOperator().GetSignedContractData(
                                         isISO15118_20
                                             ? other.Request_2 (otherRoot)
                                             : other.Request_20(otherRoot)
                                     );

            Assert.That(first. Data?.Installed,  Is.True, first. Error?.ToString());
            Assert.That(second.Data?.Installed,  Is.True, second.Error?.ToString());

            Assert.Multiple(() => {

                Assert.That(EMA_Id.Parse(Install(first.Data!.CertificateInstallationRes)),  Is.EqualTo(emaId));

                Assert.That(EMA_Id.Parse(isISO15118_20
                                             ? other.Install_2 (second.Data!.CertificateInstallationRes)
                                             : other.Install_20(second.Data!.CertificateInstallationRes)),  Is.EqualTo(emaId));

            });

        }

        #endregion

        #region A_contract_filed_as_one_of_the_other_generation_is_refused()

        /// <summary>
        /// It would replace the wrong contract, and be offered to cars that cannot read it.
        /// </summary>
        [Test]
        public async Task A_contract_filed_as_one_of_the_other_generation_is_refused()
        {

            var contract     = NewContract(emaId, pki.IssueProvisioningCertificate(pcid));

            var refused      = await new CCP_HTTPClient(baseURL, TokenFor([ OPCPRole.CPS ])).
                                         AddSignedContractData(
                                             new SignedContractData(
                                                 emaId,
                                                 pcid,
                                                 contract.SignedContractDataXML,
                                                 isISO15118_20
                                                     ? XSD_MsgDefNamespace.ISO15118_2
                                                     : XSD_MsgDefNamespace.ISO15118_20
                                             )
                                         );

            Assert.Multiple(async () => {
                Assert.That(refused.HTTPStatusCode,          Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(refused.Error?.ToString(),       Does.Contain(MsgDefNamespace.ToString()));
                Assert.That(await ccpAPI.Store.Get(emaId),   Is.Empty);
            });

        }

        #endregion

        #region A_vehicle_of_a_manufacturer_nobody_admitted_is_refused()

        /// <summary>
        /// Its request is flawless and its signature is genuine. Only its certificate is home-made.
        /// </summary>
        [Test]
        public async Task A_vehicle_of_a_manufacturer_nobody_admitted_is_refused()
        {

            var impostor   = new TestVehicle(new PnCTestPKI(pki.Algorithm, "Impostor").IssueProvisioningCertificate(pcid));
            var root       = pki.V2GRoot.Certificate;

            var refused    = await ChargePointOperator().GetSignedContractData(
                                       isISO15118_20
                                           ? impostor.Request_20(root)
                                           : impostor.Request_2 (root)
                                   );

            Assert.Multiple(() => {
                Assert.That(refused.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(refused.Error?.ToString(),  Does.Contain("not acceptable"));
            });

        }

        #endregion

        #region A_contract_reaches_the_vehicles_of_every_root_the_service_signs_under()

        /// <summary>
        /// The service has a third root, for the other generation of ISO 15118. It cannot sign this
        /// contract under that one, does not let that keep it from the others, and tells nobody, as
        /// nothing is wrong. A fourth one has a certificate that is too large for a message to a
        /// vehicle, and that somebody has to know.
        /// </summary>
        [Test]
        public async Task A_contract_reaches_the_vehicles_of_every_root_the_service_signs_under([Values] Boolean OneIsTooLarge)
        {

            var elsewhere   = new PnCTestPKI(pki.Algorithm, "Elsewhere");
            var otherCurve  = new PnCTestPKI(isISO15118_20 ? SignatureAlgorithm.secp256r1 : SignatureAlgorithm.secp521r1, "Other");
            var tooLarge    = TooLarge(new PnCTestPKI(pki.Algorithm, "Large"));
            var server      = await HTTPServer.StartNew();
            var skipped     = new List<SkippedSigner>();

            await rcpAPI.Store.Add(new RootCertificate(RootCertificateType.V2G, elsewhere.V2GRoot.Certificate));

            try
            {

                var service   = new CPS_HTTPAPI(server,
                                                new InMemoryCpsSignerStore([ otherCurve.IssueCPSSigningCertificate(),
                                                                             cpsSigner,
                                                                             elsewhere. IssueCPSSigningCertificate(),
                                                                             .. OneIsTooLarge ? [ tooLarge ] : Array.Empty<IssuedCertificate>() ]),
                                                Codec:                      Codec,
                                                ContractCertificatePool:    ccpAPI.Store,
                                                Vehicles:                   pcpAPI.Store,
                                                ContractCertificateIssuer:  CPS_HTTPAPI.IssuedBy(pki.V2GMOSubCA2),
                                                AccessTokenValidator:       tokenIssuer);

                service.OnSignerSkipped += signer => {
                    skipped.Add(signer);
                    return Task.CompletedTask;
                };

                var generated = await new CPS_HTTPClient(
                                          URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                                          TokenFor([ OPCPRole.MO_V2GPKI ], null, [ emaId.ProviderId ])
                                      ).GenerateSignedContractData(
                                          emaId,
                                          pcid,
                                          DateTimeOffset.UtcNow,
                                          DateTimeOffset.UtcNow.AddYears(1),
                                          MsgDefNamespace
                                      );

                Assert.That(generated.IsSuccess,  Is.True, generated.Error?.ToString());

            }
            finally
            {
                await server.Stop();
            }

            Assert.That((await ccpAPI.Store.Get(emaId)).Single().Signatures,  Has.Exactly(2).Items);

            Assert.That(skipped.Select(signer => (signer.V2GRoot, signer.Reason)),
                        Is.EqualTo(OneIsTooLarge
                                       ? new[] { (tooLarge.Root.Certificate, SkippedSignerReason.UnsuitableForThisContract) }
                                       : []));

            foreach (var root in new[] { pki.V2GRoot.Certificate, elsewhere.V2GRoot.Certificate })
            {

                var installed = await ChargePointOperator().GetSignedContractData(Request(root), MsgDefNamespace);

                Assert.That(installed.Data?.Installed,  Is.True, installed.Error?.ToString());
                Assert.That(installed.Data!.CpsV2GRootCertificateFingerprint,                  Is.EqualTo(root.SHA256Fingerprint));
                Assert.That(EMA_Id.Parse(Install(installed.Data.CertificateInstallationRes)),  Is.EqualTo(emaId));

            }

        }

        #endregion

        #region An_operators_own_contract_is_signed_for_its_generation(OnlyAnExpiredOne)

        /// <summary>
        /// The operator names no V2G root, and the first signing certificate of the service is for the
        /// other generation of ISO 15118. The service has to take the one that fits. When that one has
        /// expired, it says so, rather than that the other one does not fit.
        /// </summary>
        [Test]
        public async Task An_operators_own_contract_is_signed_for_its_generation([Values] Boolean OnlyAnExpiredOne)
        {

            var otherCurve  = new PnCTestPKI(isISO15118_20 ? SignatureAlgorithm.secp256r1 : SignatureAlgorithm.secp521r1, "Other");
            var fitting     = OnlyAnExpiredOne
                                  ? pki.IssueCPSSigningCertificate(LifeTime: TimeSpan.FromMilliseconds(1))
                                  : cpsSigner;

            var contract    = pki.IssueContractCertificate(emaId, true);
            var subCAs      = contract.SubCAs.ToArray();
            var wrapped     = ContractKeyCrypto.Wrap(contract.PrivateKey,
                                                     contract.Certificate,
                                                     pki.IssueProvisioningCertificate(pcid).Certificate);

            await WithSigners([ otherCurve.IssueCPSSigningCertificate(), fitting ], async mobilityOperator => {

                var signed = await mobilityOperator.SignContractData(
                                       new ContractData(
                                           contract.Certificate,
                                           subCAs[^1],
                                           wrapped.EncryptedPrivateKey,
                                           wrapped.DHPublicKey,
                                           subCAs.Length > 1 ? subCAs[0] : null,
                                           emaId
                                       ),
                                       XSDMsgDefNamespace:  MsgDefNamespace
                                   );

                if (OnlyAnExpiredOne)
                    Assert.Multiple(() => {
                        Assert.That(signed.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.InternalServerError));
                        Assert.That(signed.Error?.ToString(),  Does.Contain("expired at"));
                    });

                else
                {
                    Assert.That(signed.IsSuccess,                               Is.True, signed.Error?.ToString());
                    Assert.That(signed.Data!.CpsV2GRootCertificateFingerprint,  Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint));
                }

            });

        }

        #endregion

        #region The_published_signers_say_which_generation_they_are_for()

        /// <summary>
        /// An operator reads this list to find the V2G root to name.
        /// </summary>
        [Test]
        public async Task The_published_signers_say_which_generation_they_are_for()
        {

            var otherCurve  = new PnCTestPKI(isISO15118_20 ? SignatureAlgorithm.secp256r1 : SignatureAlgorithm.secp521r1, "Other");

            await WithSigners([ otherCurve.IssueCPSSigningCertificate(), cpsSigner ], async mobilityOperator => {

                var published = await mobilityOperator.GetAllCpsSigners();

                Assert.That(published.IsSuccess,  Is.True, published.Error?.ToString());

                Assert.That(published.Data!.Select(signer => (signer.CpsV2GRootCertificateFingerprint, signer.XSDMsgDefNamespace)),
                            Is.EqualTo(new[] {
                                (otherCurve.V2GRoot.Certificate.SHA256Fingerprint, isISO15118_20 ? XSD_MsgDefNamespace.ISO15118_2 : XSD_MsgDefNamespace.ISO15118_20),
                                (pki.       V2GRoot.Certificate.SHA256Fingerprint, MsgDefNamespace)
                            }));

            });

        }

        #endregion

        #region (private) WithSigners(Signers, Do)

        /// <summary>
        /// Run a provisioning service that signs with the given certificates, and an operator that
        /// talks to it.
        /// </summary>
        private async Task WithSigners(IssuedCertificate[]         Signers,
                                       Func<CPS_HTTPClient, Task>  Do)
        {

            var server = await HTTPServer.StartNew();

            try
            {

                _ = new CPS_HTTPAPI(server,
                                    new InMemoryCpsSignerStore(Signers),
                                    Codec:                 Codec,
                                    AccessTokenValidator:  tokenIssuer);

                await Do(new CPS_HTTPClient(
                             URL.Parse($"http://127.0.0.1:{server.TCPPort}"),
                             TokenFor([ OPCPRole.MO_ExternalPKI, OPCPRole.MO_V2GPKI ], null, [ emaId.ProviderId ])
                         ));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region (private) TooLarge(PKI)

        /// <summary>
        /// A good signing certificate that neither generation of ISO 15118 has room for, because of a
        /// long comment. A PKI here has no way to issue one.
        /// </summary>
        private static IssuedCertificate TooLarge(PnCTestPKI PKI)
        {

            var usual      = PKI.IssueCPSSigningCertificate();
            var template   = new Org.BouncyCastle.X509.X509Certificate(usual.Certificate.DER);
            var generator  = new Org.BouncyCastle.X509.X509V3CertificateGenerator();

            generator.SetSerialNumber(template.SerialNumber.Add(Org.BouncyCastle.Math.BigInteger.One));
            generator.SetIssuerDN    (template.IssuerDN);
            generator.SetSubjectDN   (template.SubjectDN);
            generator.SetPublicKey   (usual.PublicKey);
            generator.SetNotBefore   (template.NotBefore);
            generator.SetNotAfter    (template.NotAfter);
            generator.AddExtension   (Org.BouncyCastle.Asn1.Misc.MiscObjectIdentifiers.NetscapeCertComment,
                                      false,
                                      new Org.BouncyCastle.Asn1.DerIA5String(new String('x', 1600)));

            return new IssuedCertificate(
                       PnCCertificate.From(
                           generator.Generate(
                               new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA512withECDSA", usual.Issuer!.PrivateKey)
                           )
                       ),
                       usual.KeyPair,
                       usual.Issuer
                   );

        }

        #endregion

        #region A_vehicle_that_trusts_another_root_gets_nothing()

        [Test]
        public async Task A_vehicle_that_trusts_another_root_gets_nothing()
        {

            Assert.That((await MobilityOperator().GenerateSignedContractData(
                                   emaId,
                                   pcid,
                                   DateTimeOffset.UtcNow,
                                   DateTimeOffset.UtcNow.AddYears(1),
                                   MsgDefNamespace
                               )).IsSuccess,  Is.True);

            var installed = await ChargePointOperator().GetSignedContractData(Request(pki.UntrustedRoot.Certificate), MsgDefNamespace);

            Assert.That(installed.Data?.Installed,  Is.False, installed.Error?.ToString());

        }

        #endregion

        #region A_contract_for_the_wrong_generation_is_refused_with_a_reason()

        [Test]
        public async Task A_contract_for_the_wrong_generation_is_refused_with_a_reason()
        {

            var generated = await MobilityOperator().GenerateSignedContractData(
                                      emaId,
                                      pcid,
                                      DateTimeOffset.UtcNow,
                                      DateTimeOffset.UtcNow.AddYears(1),
                                      isISO15118_20
                                          ? XSD_MsgDefNamespace.ISO15118_2
                                          : XSD_MsgDefNamespace.ISO15118_20
                                  );

            Assert.Multiple(() => {
                Assert.That(generated.IsSuccess,              Is.False);
                Assert.That(generated.HTTPResponse?.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
            });

        }

        #endregion

    }

}
