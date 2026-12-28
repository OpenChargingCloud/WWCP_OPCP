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

using Org.BouncyCastle.Asn1.X509;

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.PKI
{

    /// <summary>
    /// What a certificate says about what it is for.
    /// </summary>
    [TestFixture]
    public class V2GLeafProfileTests
    {

        #region Data

        // Positions in the key usage extension (RFC 5280 §4.2.1.3).
        private const Int32 digitalSignature  = 0;
        private const Int32 keyAgreement      = 4;

        private static readonly PCID    pcid   = PCID.  Parse("ECD12345671234567");
        private static readonly EMA_Id  emaId  = EMA_Id.Parse("DEECD123456789");

        #endregion


        #region Every_certificate_says_what_it_is_for(Algorithm)

        [TestCase("secp256r1")]
        [TestCase("secp521r1")]
        [TestCase("ed448")]
        public void Every_certificate_says_what_it_is_for(String Algorithm)
        {

            var pki       = new PnCTestPKI(SignatureAlgorithm.Parse(Algorithm));
            var server    = KeyPurposeID.id_kp_serverAuth.Id;
            var client    = KeyPurposeID.id_kp_clientAuth.Id;

            Assert.Multiple(() => {

                foreach (var (leaf, domainComponent, use, agrees) in new[] {
                             (pki.IssueSECCCertificate("DE*ICE*E45B*78C"),             "CPO",  server,  true ),
                             (pki.IssueProvisioningCertificate(pcid),                  "OEM",  client,  true ),
                             (pki.IssueContractCertificate(emaId),                     "MO",   client,  true ),
                             (pki.IssueContractCertificate(emaId, OwnPKI: true),       "MO",   client,  true ),
                             (pki.IssueCPSSigningCertificate(),                        "CPS",  null,    false)
                         })
                {

                    var certificate = leaf.Certificate.BouncyCastleCertificate;

                    Assert.That(leaf.Certificate.DomainComponents,             Is.EqualTo(new[] { domainComponent }));
                    Assert.That(leaf.Certificate.IsCertificateAuthority,       Is.False);

                    Assert.That(certificate.GetExtendedKeyUsage()?.Select(oid => oid.Id) ?? [],
                                Is.EqualTo(use is null ? [] : new[] { use }),  domainComponent);

                    Assert.That(certificate.GetKeyUsage()![digitalSignature],  Is.True);

                    // An Ed448 key can only sign, whatever it is wanted for.
                    Assert.That(certificate.GetKeyUsage()![keyAgreement],      Is.EqualTo(agrees && Algorithm != "ed448"), domainComponent);

                    Assert.That(PnCChainValidator.Validate(leaf.Certificate,
                                                           leaf.SubCAs,
                                                           [ leaf.Root.Certificate ]).IsValid,
                                Is.True,  domainComponent);

                }

            });

        }

        #endregion

        #region A_certificate_never_outlives_its_issuer()

        [Test]
        public void A_certificate_never_outlives_its_issuer()
        {

            var pki   = new PnCTestPKI();
            var leaf  = pki.IssueProvisioningCertificate(pcid, TimeSpan.FromDays(100 * 365));

            Assert.That(leaf.Certificate.NotAfter,  Is.EqualTo(pki.OEMSubCA2.Certificate.NotAfter));

        }

        #endregion

        #region A_leaf_cannot_issue_and_nothing_is_issued_for_no_time()

        [Test]
        public void A_leaf_cannot_issue_and_nothing_is_issued_for_no_time()
        {

            var pki   = new PnCTestPKI();
            var leaf  = pki.IssueProvisioningCertificate(pcid);

            Assert.Multiple(() => {

                Assert.That(() => V2GLeafProfile.Contract.Issue(emaId.ToString(), leaf.KeyPair.Public, leaf,            TimeSpan.FromDays(1)),
                            Throws.ArgumentException);

                Assert.That(() => V2GLeafProfile.Contract.Issue(emaId.ToString(), leaf.KeyPair.Public, pki.V2GMOSubCA2, TimeSpan.Zero),
                            Throws.ArgumentException);

            });

        }

        #endregion

    }

}
