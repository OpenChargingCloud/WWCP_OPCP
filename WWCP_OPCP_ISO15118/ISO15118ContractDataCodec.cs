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

using Org.BouncyCastle.Crypto;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118
{

    /// <summary>
    /// The messages and signatures of ISO 15118, as vehicles read them and as Hubject's ecosystem
    /// exchanges them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Requests and responses are EXI. What a contract provisioning service signs is stored and passed
    /// on as XML: OPCP says no more about it than "base64", but the example in <c>cps.v1.json</c> is a
    /// <c>V2G_Message</c> with a <c>CertificateInstallationRes</c> and the signature over it in its
    /// header. What a charging station gets is the same message with a session, in EXI. Nothing is
    /// signed anew on the way.
    /// </para>
    /// <para>
    /// The curve decides on the generation, since each has only one: secp256r1 is ISO 15118-2 and
    /// secp521r1 is ISO 15118-20. Ed448 is refused. ISO 15118-20 knows it, but transports a contract
    /// key of 56 bytes there, and an Ed448 key has 57.
    /// </para>
    /// <para>
    /// ISO 15118-2 is checked against the messages and signatures of Hubject's own service in the
    /// examples of the specification. For ISO 15118-20 nobody has published any. That half follows the
    /// standard and is checked against WWCP_ISO15118 only.
    /// </para>
    /// <para>
    /// The signature of a request proves that whoever sent it has the key of the certificate in it. It
    /// does not prove that a manufacturer issued that certificate. The contract certificate pool, which
    /// knows the roots of the manufacturers, sees to that.
    /// </para>
    /// </remarks>
    public class ISO15118ContractDataCodec : IContractDataCodec
    {

        #region Data

        /// <summary>
        /// The specification's own wording for a request that cannot be read.
        /// </summary>
        private const String UnreadableRequest = "EXI format is invalid!";

        #endregion


        #region TryDecodeInstallationRequest(Request, out Decoded, out ErrorResponse)

        /// <summary>
        /// Read what a vehicle asked for, and check that it was that vehicle.
        /// </summary>
        /// <param name="Request">The certificate installation request, in EXI.</param>
        /// <param name="Decoded">What the vehicle asked for.</param>
        /// <param name="ErrorResponse">Why it could not be read.</param>
        public Boolean TryDecodeInstallationRequest(Byte[]                                                   Request,
                                                    [NotNullWhen(true)]  out CertificateInstallationRequest? Decoded,
                                                    [NotNullWhen(false)] out String?                         ErrorResponse)
        {

            Decoded = null;

            try
            {

                // Nothing around the message says which generation it is of.
                Decoded        = ISO15118_2Messages. ReadRequest(Request) ??
                                 ISO15118_20Messages.ReadRequest(Request);

                ErrorResponse  = Decoded is null
                                     ? UnreadableRequest
                                     : null;

                return Decoded is not null;

            }
            catch (Exception e)
            {
                ErrorResponse  = "The certificate installation request is not acceptable: " + e.Message;
                return false;
            }

        }

        #endregion

        #region SignContractData(ContractData, EMAId, PCID, SignerCertificate, SigningKey, SignerSubCAs = null, XSDMsgDefNamespace = null)

        /// <summary>
        /// Sign contract data, as a contract provisioning service does.
        /// </summary>
        /// <param name="ContractData">The contract certificate, its chain, and the wrapped key.</param>
        /// <param name="EMAId">The contract.</param>
        /// <param name="PCID">The vehicle it is for. ISO 15118 has no field for it.</param>
        /// <param name="SignerCertificate">The certificate the signature is made under.</param>
        /// <param name="SigningKey">The key to sign with.</param>
        /// <param name="SignerSubCAs">The intermediates between the signer and its V2G root.</param>
        /// <param name="XSDMsgDefNamespace">The generation of ISO 15118 to sign for, when it is stated.</param>
        /// <exception cref="NotSupportedException">When ISO 15118 has no way to transport this.</exception>
        public Byte[] SignContractData(ContractData                  ContractData,
                                       EMA_Id                        EMAId,
                                       PCID?                         PCID,
                                       PnCCertificate                SignerCertificate,
                                       AsymmetricKeyParameter        SigningKey,
                                       IEnumerable<PnCCertificate>?  SignerSubCAs         = null,
                                       XSD_MsgDefNamespace?          XSDMsgDefNamespace   = null)
        {

            var curve         = ContractData.ContractCertificate.SignatureAlgorithm;
            var isISO15118_2  = curve == SignatureAlgorithm.secp256r1;

            if (!isISO15118_2 && curve != SignatureAlgorithm.secp521r1)
                throw new NotSupportedException($"ISO 15118 has no contract certificates on {curve?.ToString() ?? "an unknown curve"} whose key could be sent to a vehicle!");

            if (XSDMsgDefNamespace.HasValue && XSDMsgDefNamespace.Value.IsISO15118_2 != isISO15118_2)
                throw new NotSupportedException($"A contract certificate on {curve} is not one of '{XSDMsgDefNamespace}'!");

            if (SignerCertificate.SignatureAlgorithm != curve)
                throw new NotSupportedException($"Contract data on {curve} cannot be signed with a certificate on {SignerCertificate.SignatureAlgorithm?.ToString() ?? "an unknown curve"}!");

            var signerSubCAs  = (SignerSubCAs ?? []).ToArray();

            return isISO15118_2
                       ? ISO15118_2Messages. Sign(ContractData, EMAId, SignerCertificate, SigningKey, signerSubCAs)
                       : ISO15118_20Messages.Sign(ContractData,        SignerCertificate, SigningKey, signerSubCAs);

        }

        #endregion

        #region TryReadSigner(SignedContractData, out SignerCertificate, out SignerSubCAs, out ErrorResponse)

        /// <summary>
        /// Verify the signature of signed contract data, and say who made it.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, in XML.</param>
        /// <param name="SignerCertificate">The certificate the signature was verified under.</param>
        /// <param name="SignerSubCAs">The intermediates that came with it.</param>
        /// <param name="ErrorResponse">Why the signature is not acceptable.</param>
        public Boolean TryReadSigner(Byte[]                                   SignedContractData,
                                     [NotNullWhen(true)]  out PnCCertificate? SignerCertificate,
                                     out IEnumerable<PnCCertificate>          SignerSubCAs,
                                     [NotNullWhen(false)] out String?         ErrorResponse)
        {

            SignerCertificate  = null;
            SignerSubCAs       = [];

            if (!TryRead(SignedContractData, out var message, out ErrorResponse))
                return false;

            SignerCertificate  = message.Signer;
            SignerSubCAs       = message.SignerSubCAs;
            return true;

        }

        #endregion

        #region TryReadSignedContractData(SignedContractData, out ContractData, out ErrorResponse)

        /// <summary>
        /// Read the contract data out of what the contract provisioning service signed, once its
        /// signature turned out to be genuine.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, in XML.</param>
        /// <param name="ContractData">What it contains.</param>
        /// <param name="ErrorResponse">Why it could not be read.</param>
        public Boolean TryReadSignedContractData(Byte[]                                 SignedContractData,
                                                 [NotNullWhen(true)]  out ContractData? ContractData,
                                                 [NotNullWhen(false)] out String?       ErrorResponse)
        {

            ContractData = null;

            if (!TryRead(SignedContractData, out var message, out ErrorResponse))
                return false;

            ContractData = message.ContractData;
            return true;

        }

        #endregion

        #region GenerationOf(SignedContractData)

        /// <summary>
        /// Which generation of ISO 15118 signed contract data is written in, or null when it cannot
        /// be read.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, in XML.</param>
        public XSD_MsgDefNamespace? GenerationOf(Byte[] SignedContractData)

            => !TryRead(SignedContractData, out var message, out _)
                   ? null
                   : message.IsISO15118_20
                         ? XSD_MsgDefNamespace.ISO15118_20
                         : XSD_MsgDefNamespace.ISO15118_2;

        #endregion

        #region TryEncodeInstallationResponse(SignedContractData, out Response, out ErrorResponse, SessionId = null)

        /// <summary>
        /// Turn what the contract provisioning service signed into what goes back to the vehicle.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, in XML.</param>
        /// <param name="Response">The certificate installation response, in EXI.</param>
        /// <param name="ErrorResponse">Why it could not be produced.</param>
        /// <param name="SessionId">The ISO 15118 session the response belongs to, when it is known.</param>
        public Boolean TryEncodeInstallationResponse(Byte[]                            SignedContractData,
                                                     [NotNullWhen(true)]  out Byte[]?  Response,
                                                     [NotNullWhen(false)] out String?  ErrorResponse,
                                                     Byte[]?                           SessionId   = null)
        {

            Response = null;

            if (!TryRead(SignedContractData, out var message, out ErrorResponse))
                return false;

            Response = message.ToEXI(SessionId);
            return true;

        }

        #endregion

        #region EncodeNegativeResponse(Reason, SessionId = null, XSDMsgDefNamespace = null)

        /// <summary>
        /// A response saying that nothing could be installed.
        /// </summary>
        /// <param name="Reason">Why nothing could be installed.</param>
        /// <param name="SessionId">The ISO 15118 session the response belongs to, when it is known.</param>
        /// <param name="XSDMsgDefNamespace">The generation of ISO 15118 the vehicle asked in. ISO 15118-2 when it is not known.</param>
        public Byte[] EncodeNegativeResponse(String                Reason,
                                             Byte[]?               SessionId            = null,
                                             XSD_MsgDefNamespace?  XSDMsgDefNamespace   = null)

            => XSDMsgDefNamespace?.IsISO15118_20 == true
                   ? ISO15118_20Messages.NothingInstalled(SessionId)
                   : ISO15118_2Messages. NothingInstalled(SessionId, Reason);

        #endregion


        #region (private, static) TryRead(SignedContractData, out Message, out ErrorResponse)

        /// <summary>
        /// Read signed contract data of either generation, and verify it.
        /// </summary>
        private static Boolean TryRead(Byte[]                                              SignedContractData,
                                       [NotNullWhen(true)]  out SignedContractMessage?     Message,
                                       [NotNullWhen(false)] out String?                    ErrorResponse)
        {

            Message        = null;
            ErrorResponse  = null;

            try
            {

                var root           = SignedXML.Parse(SignedContractData);
                var isISO15118_20  = root.Name == ISO15118_20Messages.RootElement;

                Message            = (isISO15118_20
                                          ? ISO15118_20Messages.Read(root)
                                          : ISO15118_2Messages. Read(root)) with { IsISO15118_20 = isISO15118_20 };

                return true;

            }
            catch (Exception e)
            {
                ErrorResponse = "The signed contract data is not acceptable: " + e.Message;
                return false;
            }

        }

        #endregion

    }


    /// <summary>
    /// Signed contract data whose signature has been verified.
    /// </summary>
    /// <param name="ContractData">What was signed.</param>
    /// <param name="Signer">The certificate it was signed with.</param>
    /// <param name="SignerSubCAs">The intermediates that came with it.</param>
    /// <param name="ToEXI">The message to the vehicle, in the given session.</param>
    internal sealed record SignedContractMessage(ContractData                 ContractData,
                                                 PnCCertificate               Signer,
                                                 IEnumerable<PnCCertificate>  SignerSubCAs,
                                                 Func<Byte[]?, Byte[]>        ToEXI)
    {

        /// <summary>
        /// Whether this is a message of ISO 15118-20, and not of ISO 15118-2.
        /// </summary>
        public Boolean IsISO15118_20 { get; init; }

    }

}
