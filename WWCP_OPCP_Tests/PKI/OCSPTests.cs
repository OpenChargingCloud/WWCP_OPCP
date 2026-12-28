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
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.PKI;

using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.PKI
{

    /// <summary>
    /// Asking a responder whether a certificate is still good, over HTTP, as RFC 6960 describes.
    ///
    /// The Plug&amp;Charge ecosystem leans on this in more places than it looks: publishing a
    /// vehicle's certificate checks it, handing that certificate out checks it again, and a
    /// mobility operator checks it before concluding a contract.
    /// </summary>
    [TestFixture]
    public class OCSPTests : AOPCPEcosystemTests
    {

        #region Setup

        [SetUp]
        public void ForgetRevocations()
        {
            foreach (var certificate in issued)
                oemResponder.Unrevoke(certificate);

            issued.Clear();
        }

        private readonly List<PnCCertificate> issued = [];

        private IssuedCertificate NewVehicle(String PCIDText = "ECD12345671234567")
        {
            var vehicle = pki.IssueProvisioningCertificate(PCID.Parse(PCIDText));
            issued.Add(vehicle.Certificate);
            return vehicle;
        }

        #endregion


        #region A_certificate_nobody_revoked_is_good()

        [Test]
        public async Task A_certificate_nobody_revoked_is_good()
        {

            var vehicle  = NewVehicle();
            var client   = new OCSPClient(ocspURL);

            var result   = await client.CheckStatus(vehicle.Certificate,
                                                    pki.OEMSubCA2.Certificate);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(OCSPCertificateStatus.Good), result.Reason);
                Assert.That(result.IsGood,     Is.True);
                Assert.That(result.IsRevoked,  Is.False);
                Assert.That(result.RevokedAt,  Is.Null);
            });

        }

        #endregion

        #region A_revoked_certificate_is_reported_with_its_reason()

        [Test]
        public async Task A_revoked_certificate_is_reported_with_its_reason()
        {

            var vehicle    = NewVehicle();
            var revokedAt  = DateTimeOffset.UtcNow.AddHours(-3);

            oemResponder.Revoke(vehicle.Certificate,
                                RevocationReason.KeyCompromise,
                                revokedAt);

            var result     = await new OCSPClient(ocspURL).CheckStatus(vehicle.Certificate,
                                                                       pki.OEMSubCA2.Certificate);

            Assert.Multiple(() => {
                Assert.That(result.Status,            Is.EqualTo(OCSPCertificateStatus.Revoked), result.Reason);
                Assert.That(result.IsRevoked,         Is.True);
                Assert.That(result.RevocationReason,  Is.EqualTo(RevocationReason.KeyCompromise));
                Assert.That(result.RevokedAt,         Is.EqualTo(revokedAt).Within(TimeSpan.FromSeconds(1)));
            });

        }

        #endregion

        #region Revoking_one_certificate_leaves_the_others_alone()

        [Test]
        public async Task Revoking_one_certificate_leaves_the_others_alone()
        {

            var one      = NewVehicle("ECD11111111111111");
            var another  = NewVehicle("ECD22222222222222");

            oemResponder.Revoke(one.Certificate);

            var client   = new OCSPClient(ocspURL);

            var first    = await client.CheckStatus(one.    Certificate, pki.OEMSubCA2.Certificate);
            var second   = await client.CheckStatus(another.Certificate, pki.OEMSubCA2.Certificate);

            Assert.Multiple(() => {
                Assert.That(first.IsRevoked,   Is.True);
                Assert.That(second.IsGood,     Is.True, second.Reason);
                Assert.That(oemResponder.RevokedCount,  Is.EqualTo(1));
            });

        }

        #endregion

        #region An_answer_signed_by_the_wrong_authority_is_not_believed()

        /// <summary>
        /// The response is genuine, well-formed and about the right serial - and signed by an
        /// authority that has no business answering for this certificate. Accepting it would let
        /// anyone with a responder vouch for anyone else's certificates.
        /// </summary>
        [Test]
        public async Task An_answer_signed_by_the_wrong_authority_is_not_believed()
        {

            var vehicle = NewVehicle();

            var result  = await new OCSPClient(ocspURL).CheckStatus(
                                    vehicle.Certificate,
                                    pki.CPOSubCA2.Certificate   // answers are signed by the OEM sub-CA, not this one
                                );

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(OCSPCertificateStatus.Unknown));
                Assert.That(result.Reason,  Does.Contain("not signed by the issuing authority"));
                Assert.That(result.IsGood,  Is.False, "Not knowing is never the same as good.");
            });

        }

        #endregion

        #region An_unreachable_responder_is_unknown_rather_than_good()

        /// <summary>
        /// The distinction the whole design turns on: a revocation check that could not be made
        /// has not passed. What to do about it is the caller's decision - the specification has
        /// the pools refuse - but it must never look like approval.
        /// </summary>
        [Test]
        public async Task An_unreachable_responder_is_unknown_rather_than_good()
        {

            var vehicle = NewVehicle();

            // A port nothing is listening on.
            var client  = new OCSPClient(URL.Parse("http://127.0.0.1:1/ocsp/"),
                                         RequestTimeout: TimeSpan.FromSeconds(2));

            var result  = await client.CheckStatus(vehicle.Certificate,
                                                   pki.OEMSubCA2.Certificate);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(OCSPCertificateStatus.Unknown));
                Assert.That(result.IsGood,     Is.False);
                Assert.That(result.Reason,     Is.Not.Empty);
            });

        }

        #endregion

        #region Nonsense_in_place_of_a_request_gets_an_OCSP_answer_not_an_HTTP_error()

        /// <summary>
        /// RFC 6960 has a responder answer a malformed request with an OCSP response saying so.
        /// A client that speaks OCSP rather than HTTP can read that; an HTTP error it cannot.
        /// </summary>
        [Test]
        public void Nonsense_in_place_of_a_request_gets_an_OCSP_answer_not_an_HTTP_error()
        {

            var answer = oemResponder.Respond("this is not an OCSP request"u8.ToArray());

            Assert.Multiple(() => {
                Assert.That(answer,  Is.Not.Null.And.Not.Empty);
                Assert.That(() => new Org.BouncyCastle.Ocsp.OcspResp(answer),  Throws.Nothing,
                            "Whatever it says, it has to be a readable OCSP response.");
                Assert.That(new Org.BouncyCastle.Ocsp.OcspResp(answer).Status,
                            Is.EqualTo(Org.BouncyCastle.Ocsp.OcspRespStatus.MalformedRequest));
            });

        }

        #endregion

        #region The_responder_feeds_the_chain_validator()

        /// <summary>
        /// The two halves of phase 3 together, which is how the provisioning certificate pool will
        /// use them: a chain that validates until its leaf is revoked.
        /// </summary>
        [Test]
        public async Task The_responder_feeds_the_chain_validator()
        {

            var vehicle  = NewVehicle();
            var client   = new OCSPClient(ocspURL);

            // The pool asks the responder about each certificate as it walks the path.
            async Task<ChainValidationResult> Validate()
            {

                var revoked = new HashSet<String>();

                foreach (var certificate in new[] { vehicle.Certificate, pki.OEMSubCA2.Certificate })
                {

                    var issuer  = certificate == vehicle.Certificate
                                      ? pki.OEMSubCA2.Certificate
                                      : pki.OEMSubCA1.Certificate;

                    var status  = await client.CheckStatus(certificate, issuer);

                    if (status.IsRevoked)
                        revoked.Add(certificate.SHA256Fingerprint);

                }

                return PnCChainValidator.ValidateProvisioningCertificate(
                           vehicle.Certificate,
                           vehicle.SubCAs,
                           [ pki.OEMRoot.Certificate ],
                           PCID.Parse("ECD12345671234567"),
                           RevocationChecker: certificate => revoked.Contains(certificate.SHA256Fingerprint)
                       );

            }

            var before = await Validate();

            oemResponder.Revoke(vehicle.Certificate, RevocationReason.CessationOfOperation);

            var after  = await Validate();

            Assert.Multiple(() => {
                Assert.That(before.IsValid,  Is.True, before.Reason);
                Assert.That(after.IsValid,   Is.False);
                Assert.That(after.Reason,    Does.Contain("revoked"));
            });

        }

        #endregion

        #region An_answer_recorded_earlier_is_not_believed()

        /// <summary>
        /// A certificate was good, somebody kept the answer, and the certificate was revoked.
        /// Played back, that answer is still genuine and still about the right certificate.
        /// </summary>
        [Test]
        public void An_answer_recorded_earlier_is_not_believed()
        {

            var vehicle    = NewVehicle().Certificate;
            var issuer     = pki.OEMSubCA2.Certificate;

            var first      = new Byte[32];
            var second     = new Byte[32];
            second[0]      = 1;

            var recorded   = oemResponder.Respond(OCSPClient.CreateRequest(vehicle, issuer, first));

            var fresh      = OCSPClient.ReadResponse(recorded, vehicle, issuer, first);
            var replayed   = OCSPClient.ReadResponse(recorded, vehicle, issuer, second);

            Assert.Multiple(() => {
                Assert.That(fresh.   IsGood,  Is.True, fresh.Reason);
                Assert.That(replayed.Status,  Is.EqualTo(OCSPCertificateStatus.Unknown));
                Assert.That(replayed.Reason,  Does.Contain("different question"));
            });

        }

        #endregion

        #region An_answer_is_only_believed_while_it_is_valid()

        /// <summary>
        /// Responders that prepare their answers in advance send no nonce. What limits a replay
        /// then is the period the answer itself says it is good for.
        /// </summary>
        [Test]
        public void An_answer_is_only_believed_while_it_is_valid()
        {

            var vehicle   = NewVehicle().Certificate;
            var issuer    = pki.OEMSubCA2;
            var now       = DateTimeOffset.UtcNow;

            OCSPResult Read(DateTimeOffset thisUpdate, DateTimeOffset? nextUpdate)
                => OCSPClient.ReadResponse(
                       Answer(vehicle, issuer.Certificate, issuer.PrivateKey, issuer.Certificate, thisUpdate, nextUpdate),
                       vehicle, issuer.Certificate, new Byte[32], now
                   );

            Assert.Multiple(() => {

                Assert.That(Read(now.AddHours(-20), now.AddHours(  4)).IsGood,  Is.True,  "prepared this morning, valid until tonight");
                Assert.That(Read(now.AddHours(-20), now.AddHours( -4)).IsGood,  Is.False, "out of date");
                Assert.That(Read(now.AddHours(  2), now.AddHours(  4)).IsGood,  Is.False, "from the future");

                Assert.That(Read(now.AddMinutes(-10), null).           IsGood,  Is.True,  "no end stated, but recent");
                Assert.That(Read(now.AddDays   (-10), null).           IsGood,  Is.False, "no end stated, and old");

            });

        }

        #endregion

        #region A_responder_the_authority_appointed_may_answer_for_it()

        /// <summary>
        /// How real authorities run it: their own key stays offline, and a responder signs with a
        /// certificate issued for exactly that.
        /// </summary>
        [Test]
        public void A_responder_the_authority_appointed_may_answer_for_it()
        {

            var vehicle      = NewVehicle().Certificate;
            var issuer       = pki.OEMSubCA2;
            var nonce        = new Byte[32];
            var key          = PKIFactory.GenerateECCKeyPair("secp256r1");

            var appointed    = new OCSPResponder(issuer.Certificate, key.Private,
                                                 ResponderCertificate(key.Public, issuer, KeyPurposeID.id_kp_OCSPSigning));

            var question     = OCSPClient.CreateRequest(vehicle, issuer.Certificate, nonce);

            var good         = OCSPClient.ReadResponse(appointed.Respond(question), vehicle, issuer.Certificate, nonce);

            appointed.Revoke(vehicle, RevocationReason.KeyCompromise);

            var revoked      = OCSPClient.ReadResponse(appointed.Respond(question), vehicle, issuer.Certificate, nonce);

            Assert.Multiple(() => {
                Assert.That(good.   IsGood,     Is.True, good.   Reason);
                Assert.That(revoked.IsRevoked,  Is.True, revoked.Reason);
            });

        }

        #endregion

        #region Nobody_else_may_answer_for_an_authority()

        /// <summary>
        /// Two that look almost right: another vehicle of the same manufacturer, whose certificate
        /// the authority did issue but not for this, and a responder of a different authority.
        /// </summary>
        [Test]
        public void Nobody_else_may_answer_for_an_authority()
        {

            var vehicle    = NewVehicle().Certificate;
            var issuer     = pki.OEMSubCA2;
            var another    = NewVehicle("ECD22222222222222");
            var key        = PKIFactory.GenerateECCKeyPair("secp256r1");
            var elsewhere  = ResponderCertificate(key.Public, pki.CPOSubCA2, KeyPurposeID.id_kp_OCSPSigning);
            var now        = DateTimeOffset.UtcNow;

            var byVehicle  = OCSPClient.ReadResponse(
                                 Answer(vehicle, issuer.Certificate, another.PrivateKey, another.Certificate, now, now.AddHours(1)),
                                 vehicle, issuer.Certificate, new Byte[32]
                             );

            var byOther    = OCSPClient.ReadResponse(
                                 Answer(vehicle, issuer.Certificate, key.Private, elsewhere, now, now.AddHours(1)),
                                 vehicle, issuer.Certificate, new Byte[32]
                             );

            Assert.Multiple(() => {
                Assert.That(byVehicle.Status,  Is.EqualTo(OCSPCertificateStatus.Unknown));
                Assert.That(byOther.  Status,  Is.EqualTo(OCSPCertificateStatus.Unknown));
                Assert.That(byVehicle.Reason,  Does.Contain("not signed by the issuing authority"));
                Assert.That(byOther.  Reason,  Does.Contain("not signed by the issuing authority"));
            });

        }

        #endregion


        #region (private, static) Answer(Certificate, Issuer, Key, Signer, ThisUpdate, NextUpdate)

        /// <summary>
        /// "Good", without a nonce, for any period and from anybody.
        /// </summary>
        private static Byte[] Answer(PnCCertificate          Certificate,
                                     PnCCertificate          Issuer,
                                     AsymmetricKeyParameter  Key,
                                     PnCCertificate          Signer,
                                     DateTimeOffset          ThisUpdate,
                                     DateTimeOffset?         NextUpdate)
        {

            var responses = new BasicOcspRespGenerator(Signer.BouncyCastleCertificate.GetPublicKey());

            responses.AddResponse(OCSPResponder.CertificateIDOf(Certificate, Issuer),
                                  CertificateStatus.Good,
                                  ThisUpdate. UtcDateTime,
                                  NextUpdate?.UtcDateTime,
                                  null);

            return new OCSPRespGenerator().Generate(
                       OCSPRespGenerator.Successful,
                       responses.Generate("SHA256withECDSA", Key, [ Signer.BouncyCastleCertificate ], ThisUpdate.UtcDateTime)
                   ).GetEncoded();

        }

        #endregion

        #region (private, static) ResponderCertificate(PublicKey, Issuer, Purpose)

        /// <summary>
        /// Hermod's factory issues no certificates for this purpose, so this one is made by hand.
        /// </summary>
        private static PnCCertificate ResponderCertificate(AsymmetricKeyParameter  PublicKey,
                                                           IssuedCertificate       Issuer,
                                                           KeyPurposeID            Purpose)
        {

            var generator = new X509V3CertificateGenerator();

            generator.SetSerialNumber(BigInteger.ValueOf(4711));
            generator.SetSubjectDN   (new X509Name("CN=OCSP Responder"));
            generator.SetIssuerDN    (Issuer.Certificate.BouncyCastleCertificate.SubjectDN);
            generator.SetNotBefore   (DateTime.UtcNow.AddDays(-1));
            generator.SetNotAfter    (DateTime.UtcNow.AddDays(30));
            generator.SetPublicKey   (PublicKey);
            generator.AddExtension   (X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(Purpose));

            return PnCCertificate.From(
                       generator.Generate(new Asn1SignatureFactory("SHA256withECDSA", Issuer.PrivateKey))
                   );

        }

        #endregion

    }

}
