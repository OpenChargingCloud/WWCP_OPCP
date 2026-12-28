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

using System.Text;

using cloud.charging.open.protocols.ISO15118_2.Generated;

using CM = cloud.charging.open.protocols.ISO15118_20.CommonMessages.Generated;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118.Tests
{

    /// <summary>
    /// What the codec signs, reads and refuses.
    /// </summary>
    [TestFixture]
    public class ISO15118ContractDataCodecTests
    {

        #region Data

        private static readonly PCID    pcid   = PCID.  Parse("ECD12345671234567");
        private static readonly EMA_Id  emaId  = EMA_Id.Parse("DEECD123456789");

        private readonly ISO15118ContractDataCodec  codec  = new ();
        private readonly PnCTestPKI                 pki2   = new (SignatureAlgorithm.secp256r1);
        private readonly PnCTestPKI                 pki20  = new (SignatureAlgorithm.secp521r1);

        private PnCTestPKI PKIOf(Boolean ISO15118_20)
            => ISO15118_20 ? pki20 : pki2;

        private Byte[] Sign(PnCTestPKI                        PKI,
                            EMA_Id?                           Contract    = null,
                            XSD_MsgDefNamespace?              Namespace   = null,
                            Func<ContractData, ContractData>? Change      = null)
        {

            var signer    = PKI.IssueCPSSigningCertificate();
            var contract  = PKI.IssueContractCertificate(emaId);
            var wrapped   = ContractKeyCrypto.Wrap(contract.PrivateKey, contract.Certificate, PKI.IssueProvisioningCertificate(pcid).Certificate);
            var subCAs    = contract.SubCAs.ToArray();
            var data      = new ContractData(contract.Certificate, subCAs[^1], wrapped.EncryptedPrivateKey, wrapped.DHPublicKey, subCAs[0], emaId);

            return codec.SignContractData(Change?.Invoke(data) ?? data,
                                          Contract ?? emaId,
                                          pcid,
                                          signer.Certificate,
                                          signer.PrivateKey,
                                          signer.SubCAs,
                                          Namespace);

        }

        #endregion


        #region A_request_says_who_asks_and_what_for()

        [Test]
        public void A_request_says_who_asks_and_what_for()
        {

            var root2   = pki2. V2GRoot.Certificate;
            var root20  = pki20.V2GRoot.Certificate;

            Assert.That(codec.TryDecodeInstallationRequest(new TestVehicle(pki2. IssueProvisioningCertificate(pcid)).Request_2 (root2),
                                                           out var request2,  out var errorResponse),  Is.True, errorResponse);

            Assert.That(codec.TryDecodeInstallationRequest(new TestVehicle(pki20.IssueProvisioningCertificate(pcid)).Request_20(root20, "DE-ECD-123456789"),
                                                           out var request20, out errorResponse),      Is.True, errorResponse);

            Assert.Multiple(() => {

                Assert.That(request2!.PCID,                                Is.EqualTo(pcid));
                Assert.That(request2.ProvisioningCertificate.CommonName,   Is.EqualTo(pcid.ToString()));
                Assert.That(request2.ProvisioningSubCAs,                   Is.Empty, "There is no field for them.");
                Assert.That(request2.SessionId,                            Is.EqualTo(TestVehicle.SessionId));
                Assert.That(request2.XSDMsgDefNamespace,                   Is.EqualTo(XSD_MsgDefNamespace.ISO15118_2));
                Assert.That(request2.RootCertificateIds.Single().Names(root2),    Is.True);
                Assert.That(request2.PrioritizedEMAIds,                    Is.Empty);

                Assert.That(request20!.PCID,                               Is.EqualTo(pcid));
                Assert.That(request20.ProvisioningSubCAs.Select(subCA => subCA.SHA256Fingerprint),
                                                                           Is.EqualTo(new[] { pki20.OEMSubCA2.Certificate.SHA256Fingerprint,
                                                                                              pki20.OEMSubCA1.Certificate.SHA256Fingerprint }));
                Assert.That(request20.SessionId,                           Is.EqualTo(TestVehicle.SessionId));
                Assert.That(request20.XSDMsgDefNamespace?.IsISO15118_20,   Is.True);
                Assert.That(request20.RootCertificateIds.Single().Names(root20),  Is.True);
                Assert.That(request20.PrioritizedEMAIds,                   Is.EqualTo(new[] { emaId }));
                Assert.That(request20.MaximumContractCertificateChains,    Is.EqualTo(3));

            });

        }

        #endregion

        #region A_request_signed_by_another_vehicle_is_refused()

        [Test]
        public void A_request_signed_by_another_vehicle_is_refused()
        {

            var vehicle  = new TestVehicle(pki2.IssueProvisioningCertificate(pcid));
            var other    = new TestVehicle(pki2.IssueProvisioningCertificate(PCID.Parse("ECD76543217654321")));

            Assert.That(codec.TryDecodeInstallationRequest(vehicle.Request_2(pki2.V2GRoot.Certificate, KeyOf: other), out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Does.Contain("signature"));

        }

        #endregion

        #region A_request_nobody_signed_is_refused()

        [Test]
        public void A_request_nobody_signed_is_refused()
        {

            var signed    = (V2G_Message) Iso2Codec.DecodeAny(new TestVehicle(pki2.IssueProvisioningCertificate(pcid)).Request_2(pki2.V2GRoot.Certificate), out _);
            var unsigned  = signed with { Header = signed.Header with { Signature = null } };
            var buffer    = new Byte[8192];

            Assert.That(unsigned.TryEncode(buffer, out var length),  Is.True);
            Assert.That(codec.TryDecodeInstallationRequest(buffer[..length], out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Does.Contain("not signed"));

        }

        #endregion

        #region What_is_not_a_request_is_refused(Hex)

        [TestCase("")]
        [TestCase("00")]
        [TestCase("8098")]
        [TestCase("7b22706369642c")]
        public void What_is_not_a_request_is_refused(String Hex)
        {
            Assert.That(codec.TryDecodeInstallationRequest(Convert.FromHexString(Hex), out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Is.EqualTo("EXI format is invalid!"));
        }

        #endregion


        #region Signed_contract_data_is_read_back(ISO15118_20)

        [Test]
        public void Signed_contract_data_is_read_back([Values] Boolean ISO15118_20)
        {

            ContractData? signed = null;

            var xml = Sign(PKIOf(ISO15118_20), Change: data => signed = data);

            Assert.That(codec.TryReadSignedContractData(xml, out var read, out var errorResponse),            Is.True, errorResponse);
            Assert.That(codec.TryReadSigner(xml, out var signer, out var signerSubCAs, out errorResponse),    Is.True, errorResponse);

            Assert.Multiple(() => {
                Assert.That(read!.Contract,                                                Is.EqualTo(emaId));
                Assert.That(read.ContractCertificate.DER,                                  Is.EqualTo(signed!.ContractCertificate.DER));
                Assert.That(read.SubCAs.Select(subCA => subCA.SHA256Fingerprint),          Is.EqualTo(signed.SubCAs.Select(subCA => subCA.SHA256Fingerprint)));
                Assert.That(read.ContractSignatureEncryptedPrivateKey,                     Is.EqualTo(signed.ContractSignatureEncryptedPrivateKey));
                Assert.That(read.DHPublicKey,                                              Is.EqualTo(signed.DHPublicKey));
                Assert.That(signer!.CommonName,                                            Is.EqualTo("CPS Provisioning Signer"));
                Assert.That(signerSubCAs.Count(),                                          Is.EqualTo(2));
            });

        }

        #endregion

        #region Signed_contract_data_somebody_changed_is_refused(ISO15118_20)

        /// <summary>
        /// Every binary field there is, one after the other: a certificate of the signer is the only one
        /// the signature does not cover, and then it is not the signer's any more.
        /// </summary>
        [Test]
        public void Signed_contract_data_somebody_changed_is_refused([Values] Boolean ISO15118_20)
        {

            var text      = Encoding.UTF8.GetString(Sign(PKIOf(ISO15118_20)));
            var elements  = ISO15118_20
                                ? new[] { "SECP521_EncryptedPrivateKey", "DHPublicKey" }
                                : [ "ContractSignatureEncryptedPrivateKey", "DHpublickey" ];

            Assert.Multiple(() => {

                foreach (var element in elements.Append("SignatureValue").Append("DigestValue"))
                {

                    var start    = text.IndexOf('>', text.IndexOf(":" + element, StringComparison.Ordinal) is var prefixed and >= 0
                                                         ? prefixed
                                                         : text.IndexOf("<" + element, StringComparison.Ordinal)) + 5;

                    var changed  = text[..start] + (text[start] == 'A' ? 'B' : 'A') + text[(start + 1)..];

                    Assert.That(codec.TryReadSignedContractData(Encoding.UTF8.GetBytes(changed), out _, out _),  Is.False, element);

                }

            });

        }

        #endregion

        #region A_document_with_entities_is_refused()

        [Test]
        public void A_document_with_entities_is_refused()
        {

            var text = Encoding.UTF8.GetString(Sign(pki2)).
                           Replace("?><", "?><!DOCTYPE x [ <!ENTITY e SYSTEM \"file:///c:/windows/win.ini\"> ]><");

            Assert.That(text,  Does.Contain("DOCTYPE"));
            Assert.That(codec.TryReadSignedContractData(Encoding.UTF8.GetBytes(text), out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Does.Contain("DTD"));

        }

        #endregion

        #region Signed_data_for_another_contract_than_the_certificate_s_is_refused()

        [Test]
        public void Signed_data_for_another_contract_than_the_certificate_s_is_refused()
        {
            Assert.That(codec.TryReadSignedContractData(Sign(pki2, Contract: EMA_Id.Parse("DEECD987654321")), out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Does.Contain("DEECD987654321"));
        }

        #endregion


        #region What_ISO_15118_cannot_transport_is_not_signed()

        [Test]
        public void What_ISO_15118_cannot_transport_is_not_signed()
        {

            static ContractData With(ContractData data, Byte[]? key = null, Byte[]? dh = null)
                => new (data.ContractCertificate, data.SubCAs.Last(), key ?? data.ContractSignatureEncryptedPrivateKey, dh ?? data.DHPublicKey, data.SubCAs.First(), emaId);

            Assert.Multiple(() => {

                Assert.That(() => Sign(pki2,  Namespace: XSD_MsgDefNamespace.ISO15118_20),       Throws.TypeOf<NotSupportedException>());
                Assert.That(() => Sign(pki20, Namespace: XSD_MsgDefNamespace.ISO15118_2),        Throws.TypeOf<NotSupportedException>());
                Assert.That(() => Sign(pki20, Namespace: XSD_MsgDefNamespace.ISO15118_20_2020),  Throws.Nothing);

                Assert.That(() => Sign(pki2,  Change: data => With(data, key: new Byte[60])),    Throws.TypeOf<NotSupportedException>());
                Assert.That(() => Sign(pki2,  Change: data => With(data, dh:  new Byte[33])),    Throws.TypeOf<NotSupportedException>());
                Assert.That(() => Sign(pki20, Change: data => With(data, key: new Byte[48])),    Throws.TypeOf<NotSupportedException>());

            });

        }

        #endregion

        #region A_key_that_is_not_the_signer_s_signs_nothing()

        [Test]
        public void A_key_that_is_not_the_signer_s_signs_nothing()
        {

            var contract  = pki2.IssueContractCertificate(emaId);
            var subCAs    = contract.SubCAs.ToArray();
            var data      = new ContractData(contract.Certificate, subCAs[^1], new Byte[48], new Byte[65], subCAs[0], emaId);

            Assert.That(() => codec.SignContractData(data, emaId, pcid, pki2.IssueCPSSigningCertificate().Certificate, contract.PrivateKey),
                        Throws.ArgumentException);

        }

        #endregion


        #region The_answer_that_there_is_no_contract_is_in_the_generation_that_was_asked_in()

        [Test]
        public void The_answer_that_there_is_no_contract_is_in_the_generation_that_was_asked_in()
        {

            var answer2   = (V2G_Message)                   Iso2Codec.             DecodeAny(codec.EncodeNegativeResponse(new String('x', 100), TestVehicle.SessionId), out _);
            var answer20  = (CM.CertificateInstallationRes) CM.CommonMessagesCodec.DecodeAny(codec.EncodeNegativeResponse("No contract.", TestVehicle.SessionId, XSD_MsgDefNamespace.ISO15118_20), out _);

            Assert.Multiple(() => {

                Assert.That(((CertificateInstallationResType) answer2.Body.BodyElement!).ResponseCode,  Is.EqualTo(ResponseCode.FAILED_NoCertificateAvailable));
                Assert.That(answer2.Header.Notification?.FaultMsg?.Length,                              Is.EqualTo(64), "There is no room for more.");

                Assert.That(answer20.ResponseCode,                                                      Is.EqualTo(CM.ResponseCode.WARNING_NoContractMatchingPCIDFound));
                Assert.That(answer20.Header.SessionID,                                                  Is.EqualTo(TestVehicle.SessionId));

            });

        }

        #endregion

    }

}
