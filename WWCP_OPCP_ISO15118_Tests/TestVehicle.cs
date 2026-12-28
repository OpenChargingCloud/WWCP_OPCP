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
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Pkcs;

using cloud.charging.open.protocols.ISO15118_2.Generated;

using ISO2  = cloud.charging.open.protocols.ISO15118.StateMachines.Iso2;
using ISO20 = cloud.charging.open.protocols.ISO15118.StateMachines.Iso20;
using CM    = cloud.charging.open.protocols.ISO15118_20.CommonMessages.Generated;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118.Tests
{

    /// <summary>
    /// A vehicle asking for a contract, built from WWCP_ISO15118 and none of our own code: it signs
    /// its request, verifies the answer, and gets at the private key in it by itself.
    /// </summary>
    internal sealed class TestVehicle(IssuedCertificate Provisioning)
    {

        private readonly Byte[] pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(Provisioning.PrivateKey).GetDerEncoded();

        /// <summary>The session it is in.</summary>
        internal static readonly Byte[] SessionId = [ 0x69, 0xFC, 0x09, 0x89, 0x51, 0x68, 0xC8, 0xB2 ];


        #region Request_2 (Root, KeyOf = null)

        /// <summary>
        /// Ask in ISO 15118-2.
        /// </summary>
        /// <param name="Root">The V2G root it trusts.</param>
        /// <param name="KeyOf">Whose key to sign with, when it is not its own.</param>
        internal Byte[] Request_2(PnCCertificate Root, TestVehicle? KeyOf = null)
        {

            var request   = new CertificateInstallationReqType(
                                "ID1",
                                Provisioning.Certificate.DER,
                                new ListOfRootCertificateIDsType([
                                    new X509IssuerSerialType(Root.IssuerName, new System.Numerics.BigInteger(Root.BouncyCastleCertificate.SerialNumber.ToByteArray(), isBigEndian: true))
                                ])
                            );

            var buffer    = new Byte[8192];
            Assert.That(Iso2Codec.EncodeFragment_CertificateInstallationReq(request, buffer, out var length), Is.True);

            var message   = new V2G_Message(
                                new MessageHeaderType(
                                    SessionId,
                                    Notification: null,
                                    ISO2.XmlDsigInterop2.Sign("ID1", buffer.AsSpan(0, length), (KeyOf ?? this).Sign())
                                ),
                                new BodyType(request)
                            );

            Assert.That(message.TryEncode(buffer, out length), Is.True);

            return buffer[..length];

        }

        #endregion

        #region Request_20(Root, Wanted)

        /// <summary>
        /// Ask in ISO 15118-20.
        /// </summary>
        /// <param name="Root">The V2G root it trusts.</param>
        /// <param name="Wanted">The contracts it would like best.</param>
        internal Byte[] Request_20(PnCCertificate Root, params String[] Wanted)
        {

            var chain     = new CM.SignedCertificateChainType(
                                "ID1",
                                Provisioning.Certificate.DER,
                                new CM.SubCertificatesType([.. Provisioning.SubCAs.Select(subCA => subCA.DER)])
                            );

            var buffer    = new Byte[16384];
            Assert.That(CM.CommonMessagesCodec.EncodeFragment_OEMProvisioningCertificateChain(chain, buffer, out var length), Is.True);

            var message   = new CM.CertificateInstallationReq(
                                new CM.MessageHeaderType(
                                    SessionId,
                                    1_800_000_000UL,
                                    ISO20.XmlDsigInteropSign.Sign("ID1", buffer.AsSpan(0, length), Sign(), ISO20.XmlDsigSuite.Iso20)
                                ),
                                chain,
                                new CM.ListOfRootCertificateIDsType([
                                    new CM.X509IssuerSerialType(Root.IssuerName, new System.Numerics.BigInteger(Root.BouncyCastleCertificate.SerialNumber.ToByteArray(), isBigEndian: true))
                                ]),
                                MaximumContractCertificateChains:  3,
                                PrioritizedEMAIDs:                 Wanted.Length > 0
                                                                       ? new CM.EMAIDListType(Wanted)
                                                                       : null
                            );

            Assert.That(CM.CommonMessagesCodec.TryEncode(message, buffer, out length), Is.True);

            return buffer[..length];

        }

        #endregion

        #region Install_2 (Response)

        /// <summary>
        /// Judge and install what came back in ISO 15118-2.
        /// </summary>
        /// <param name="Response">The response, in EXI.</param>
        /// <returns>The contract it can charge under from now on.</returns>
        internal String Install_2(Byte[] Response)
        {

            var message  = (V2G_Message) Iso2Codec.DecodeAny(Response, out _);
            var body     = (CertificateInstallationResType) message.Body.BodyElement!;
            var verdict  = ISO2.Iso2ContractCheck.Evaluate(body, message.Header.Signature);

            Assert.Multiple(() => {
                Assert.That(message.Header.SessionID,  Is.EqualTo(SessionId));
                Assert.That(body.ResponseCode,         Is.EqualTo(ResponseCode.OK));
                Assert.That(verdict.DigestOk,          Is.True);
                Assert.That(verdict.SignatureOk,       Is.True);
                Assert.That(verdict.SignatureGrammar,  Is.EqualTo("xmldsig-standalone"));
            });

            using var contract     = X509CertificateLoader.LoadCertificate(body.ContractSignatureCertChain.Certificate);
            using var publicKey    = contract.GetECDsaPublicKey()!;
            using var contractKey  = ISO2.ContractProvisioning.RecoverContractKey(Agree(), body.DHpublickey.Value, body.ContractSignatureEncryptedPrivateKey.Value);

            Assert.That(ISO2.ContractProvisioning.Matches(contractKey, publicKey),  Is.True,
                        "The key it unwrapped is the one of the certificate.");

            return body.EMAID.Value;

        }

        #endregion

        #region Install_20(Response)

        /// <summary>
        /// Judge and install what came back in ISO 15118-20.
        /// </summary>
        /// <param name="Response">The response, in EXI.</param>
        /// <returns>The contract it can charge under from now on.</returns>
        internal String Install_20(Byte[] Response)
        {

            var message  = (CM.CertificateInstallationRes) CM.CommonMessagesCodec.DecodeAny(Response, out _);
            var data     = message.SignedInstallationData;
            var verdict  = ISO20.Iso20ContractCheck.Evaluate(message, message.Header.Signature);

            Assert.Multiple(() => {
                Assert.That(message.Header.SessionID,  Is.EqualTo(SessionId));
                Assert.That(message.ResponseCode,      Is.EqualTo(CM.ResponseCode.OK));
                Assert.That(verdict.DigestOk,          Is.True);
                Assert.That(verdict.SignatureOk,       Is.True);
            });

            using var contract     = X509CertificateLoader.LoadCertificate(data.ContractCertificateChain.Certificate);
            using var publicKey    = contract.GetECDsaPublicKey()!;
            using var contractKey  = ISO20.ContractProvisioning.RecoverContractKey(Agree(),
                                                                                   data.DHPublicKey,
                                                                                   data.SECP521_EncryptedPrivateKey!,
                                                                                   Provisioning.Certificate.CommonName,
                                                                                   contract);

            Assert.That(contractKey.ExportSubjectPublicKeyInfo(),  Is.EqualTo(publicKey.ExportSubjectPublicKeyInfo()),
                        "The key it unwrapped is the one of the certificate.");

            return contract.GetNameInfo(X509NameType.SimpleName, forIssuer: false);

        }

        #endregion


        #region (private) Sign() / Agree()

        private ECDsa Sign()
        {
            var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out _);
            return key;
        }

        private ECDiffieHellman Agree()
        {
            var key = ECDiffieHellman.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out _);
            return key;
        }

        #endregion

    }

}
