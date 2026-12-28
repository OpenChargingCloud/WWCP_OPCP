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

using System.Xml.Linq;

using Org.BouncyCastle.Crypto;

using cloud.charging.open.protocols.ISO15118_20.CommonMessages;
using cloud.charging.open.protocols.ISO15118_20.CommonMessages.Generated;

using XMLDSig = cloud.charging.open.protocols.ISO15118_20.XMLDSig.Generated;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118
{

    /// <summary>
    /// The certificate installation of ISO 15118-20 (§8.3.4.3.9), where one element holds all there is
    /// to sign.
    /// </summary>
    /// <remarks>
    /// Which form signed contract data has between the services is not said anywhere for this
    /// generation. This is the one of ISO 15118-2 carried over: the message itself, in XML.
    /// </remarks>
    internal static class ISO15118_20Messages
    {

        #region Data

        private  static readonly XNamespace  CommonMessages       = "urn:iso:std:iso:15118:-20:CommonMessages";
        private  static readonly XNamespace  CommonTypes          = "urn:iso:std:iso:15118:-20:CommonTypes";

        /// <summary>The root element of signed contract data.</summary>
        internal static readonly XName       RootElement          = CommonMessages + "CertificateInstallationRes";

        private  const           Int32       MaximumSubCAs        = 3;
        private  const           Int32       MaximumCertificate   = 1600;

        /// <summary>The length of a session identification, which is fixed.</summary>
        private  const           Int32       SessionIdLength      = 8;

        private  const           Int32       EncryptedKeyLength   = 94;
        private  const           Int32       DHPublicKeyLength    = 133;

        #endregion


        #region ReadRequest(EXI)

        /// <summary>
        /// Read what a vehicle asked for.
        /// </summary>
        /// <param name="EXI">A message of a vehicle.</param>
        /// <returns>The request, or nothing when this is none of ISO 15118-20.</returns>
        /// <exception cref="Exception">When it is one, but not an acceptable one.</exception>
        internal static CertificateInstallationRequest? ReadRequest(Byte[] EXI)
        {

            CertificateInstallationReq request;

            try
            {
                if (CommonMessagesCodec.DecodeAny(EXI, out _) is not CertificateInstallationReq decoded)
                    return null;
                request = decoded;
            }
            catch
            {
                return null;
            }

            var chain    = request.OEMProvisioningCertificateChain;
            var vehicle  = PnCCertificate.FromDER(chain.Certificate);

            SignedXML.Verify(
                Map(request.Header.Signature),
                () => V2GSignature.SignedInfoFragment(request.Header.Signature!.SignedInfo),
                vehicle,
                [ (chain.Id, SignedXML.EncodeEXI((buffer, out length) => CommonMessagesCodec.EncodeFragment_OEMProvisioningCertificateChain(chain, buffer, out length))) ]
            );

            return new CertificateInstallationRequest(
                       PCID.TryParse(vehicle.CommonName) ?? throw new FormatException($"The provisioning certificate is one of '{vehicle.CommonName}', which is not a PCID!"),
                       vehicle,
                       [.. chain.SubCertificates?.Certificate.Select(PnCCertificate.FromDER) ?? []],
                       [.. request.ListOfRootCertificateIDs.RootCertificateID.Select(root => new V2GRootCertificateId(root.X509IssuerName, root.X509SerialNumber.ToString()))],
                       [.. (request.PrioritizedEMAIDs?.EMAID ?? []).Select(EMA_Id.TryParse).OfType<EMA_Id>()],
                       request.MaximumContractCertificateChains,
                       request.Header.SessionID,
                       XSD_MsgDefNamespace.ISO15118_20
                   );

        }

        #endregion

        #region Sign(ContractData, SignerCertificate, SigningKey, SignerSubCAs)

        /// <summary>
        /// Sign contract data for a vehicle that speaks ISO 15118-20.
        /// </summary>
        internal static Byte[] Sign(ContractData                 ContractData,
                                    PnCCertificate               SignerCertificate,
                                    AsymmetricKeyParameter       SigningKey,
                                    IEnumerable<PnCCertificate>  SignerSubCAs)
        {

            SignedXML.RequireLength("The encrypted private key",  ContractData.ContractSignatureEncryptedPrivateKey, EncryptedKeyLength);
            SignedXML.RequireLength("The DH public key",          ContractData.DHPublicKey,                          DHPublicKeyLength);
            SignedXML.RequireChain (ContractData.ContractCertificate,  ContractData.SubCAs,  MaximumSubCAs,  MaximumCertificate);
            SignedXML.RequireChain (SignerCertificate,                 SignerSubCAs,         MaximumSubCAs,  MaximumCertificate);

            var data       = new SignedInstallationDataType(
                                 "ID1",
                                 new ContractCertificateChainType(ContractData.ContractCertificate.DER,
                                                                  new SubCertificatesType([.. ContractData.SubCAs.Select(subCA => subCA.DER)])),
                                 EcdhCurve.SECP521,
                                 ContractData.DHPublicKey,
                                 SECP521_EncryptedPrivateKey:  ContractData.ContractSignatureEncryptedPrivateKey,
                                 X448_EncryptedPrivateKey:     null,
                                 TPM_EncryptedPrivateKey:      null
                             );

            var signature  = SignedXML.Sign(SigningKey, SignerCertificate, SignedElementsOf(data));

            return SignedXML.Write(
                       new XElement(RootElement,
                           new XAttribute(XNamespace.Xmlns + "v2gci_ct",  CommonTypes),
                           new XAttribute(XNamespace.Xmlns + "xmlsig",    SignedXML.DSig),
                           new XElement(CommonTypes + "Header",
                               SignedXML.ToXML(signature)),
                           new XElement(CommonTypes    + "ResponseCode",    nameof(ResponseCode.OK)),
                           new XElement(CommonMessages + "EVSEProcessing",  nameof(Processing.Finished)),
                           new XElement(CommonMessages + "CPSCertificateChain",
                               ToXML(SignerCertificate, SignerSubCAs)),
                           new XElement(CommonMessages + "SignedInstallationData",
                               new XAttribute(CommonMessages + "Id", data.Id),
                               new XElement(CommonMessages + "ContractCertificateChain",
                                   ToXML(ContractData.ContractCertificate, ContractData.SubCAs)),
                               new XElement(CommonMessages + "ECDHCurve",                    data.ECDHCurve.ToString()),
                               new XElement(CommonMessages + "DHPublicKey",                  Convert.ToBase64String(data.DHPublicKey)),
                               new XElement(CommonMessages + "SECP521_EncryptedPrivateKey",  Convert.ToBase64String(data.SECP521_EncryptedPrivateKey!))),
                           new XElement(CommonMessages + "RemainingContractCertificateChains", 0))
                   );

        }

        #endregion

        #region Read(Root)

        /// <summary>
        /// Read signed contract data, and verify it.
        /// </summary>
        /// <param name="Root">A certificate installation response.</param>
        /// <exception cref="Exception">When it is not acceptable.</exception>
        internal static SignedContractMessage Read(XElement Root)
        {

            var element        = Root.   Child(CommonMessages + "SignedInstallationData");
            var signerChain    = Root.   Child(CommonMessages + "CPSCertificateChain");
            var contractChain  = element.Child(CommonMessages + "ContractCertificateChain");

            if (element.Child(CommonMessages + "ECDHCurve").Value.Trim() != nameof(EcdhCurve.SECP521))
                throw new NotSupportedException("Only contract keys on secp521r1 are supported!");

            var data           = new SignedInstallationDataType(
                                     element.Id(CommonMessages),
                                     new ContractCertificateChainType(contractChain.Bytes(CommonMessages + "Certificate"),
                                                                      new SubCertificatesType(ReadSubCAs(contractChain))),
                                     EcdhCurve.SECP521,
                                     element.Bytes(CommonMessages + "DHPublicKey"),
                                     SECP521_EncryptedPrivateKey:  element.Bytes(CommonMessages + "SECP521_EncryptedPrivateKey"),
                                     X448_EncryptedPrivateKey:     null,
                                     TPM_EncryptedPrivateKey:      null
                                 );

            var signerSubCAs   = ReadSubCAs(signerChain);
            var cpsChain       = new CertificateChainType(signerChain.Bytes(CommonMessages + "Certificate"),
                                                          signerSubCAs.Length > 0
                                                              ? new SubCertificatesType(signerSubCAs)
                                                              : null);

            var signature      = Map(SignedXML.ReadSignature(Root.Child(CommonTypes + "Header")));
            var signer         = PnCCertificate.FromDER(cpsChain.Certificate);

            // [V2G20-1077]
            SignedXML.Verify(
                Map(signature),
                () => V2GSignature.SignedInfoFragment(signature!.SignedInfo),
                signer,
                SignedElementsOf(data)
            );

            var certificate    = PnCCertificate.FromDER(data.ContractCertificateChain.Certificate);

            return new SignedContractMessage(

                       SignedChain.ContractDataFrom(certificate,
                                                    data.ContractCertificateChain.SubCertificates.Certificate.Select(PnCCertificate.FromDER),
                                                    data.SECP521_EncryptedPrivateKey!,
                                                    data.DHPublicKey,
                                                    EMA_Id.TryParse(certificate.CommonName)),
                       signer,
                       [.. signerSubCAs.Select(PnCCertificate.FromDER)],

                       sessionId => Encode(new CertificateInstallationRes(
                                               HeaderOf(sessionId, signature),
                                               ResponseCode.OK,
                                               Processing.Finished,
                                               cpsChain,
                                               data,
                                               RemainingContractCertificateChains: 0
                                           ))

                   );

        }

        #endregion

        #region NothingInstalled(SessionId)

        /// <summary>
        /// A response saying that there is no contract ([V2G20-2206]).
        /// </summary>
        /// <remarks>
        /// The schema wants all of the certificates and keys even so, and those of a fixed length in
        /// that length.
        /// </remarks>
        internal static Byte[] NothingInstalled(Byte[]? SessionId)

            => Encode(new CertificateInstallationRes(
                          HeaderOf(SessionId, null),
                          ResponseCode.WARNING_NoContractMatchingPCIDFound,
                          Processing.Finished,
                          new CertificateChainType([ 0x00 ], SubCertificates: null),
                          new SignedInstallationDataType(
                              "ID1",
                              new ContractCertificateChainType([ 0x00 ], new SubCertificatesType([ [ 0x00 ] ])),
                              EcdhCurve.SECP521,
                              new Byte[DHPublicKeyLength],
                              SECP521_EncryptedPrivateKey:  new Byte[EncryptedKeyLength],
                              X448_EncryptedPrivateKey:     null,
                              TPM_EncryptedPrivateKey:      null
                          ),
                          RemainingContractCertificateChains: 0
                      ));

        #endregion


        #region (private) Encode          (Message)

        private static Byte[] Encode(CertificateInstallationRes Message)

            => SignedXML.EncodeEXI((buffer, out length) => Message.TryEncode(buffer, out length));

        #endregion

        #region (private) HeaderOf        (SessionId, Signature)

        private static MessageHeaderType HeaderOf(Byte[]? SessionId, SignatureType? Signature)

            => new (SessionId ?? new Byte[SessionIdLength],
                    (UInt64) DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    Signature);

        #endregion

        #region (private) SignedElementsOf(Data)

        private static IEnumerable<(String, Byte[])> SignedElementsOf(SignedInstallationDataType Data)

            => [
                   (Data.Id, SignedXML.EncodeEXI((buffer, out length) => CommonMessagesCodec.EncodeFragment_SignedInstallationData(Data, buffer, out length)))
               ];

        #endregion

        #region (private) Certificate chains

        private static Byte[][] ReadSubCAs(XElement Chain)

            => [.. Chain.Element(CommonMessages + "SubCertificates")?.
                         Elements(CommonMessages + "Certificate").
                         Select(certificate => Convert.FromBase64String(certificate.Value)) ?? []];

        private static IEnumerable<XElement> ToXML(PnCCertificate               Certificate,
                                                   IEnumerable<PnCCertificate>  SubCAs)
        {

            yield return new XElement(CommonMessages + "Certificate", Certificate.Base64);

            if (SubCAs.Any())
                yield return new XElement(CommonMessages + "SubCertificates",
                                          SubCAs.Select(subCA => new XElement(CommonMessages + "Certificate", subCA.Base64)));

        }

        #endregion

        #region (private) Map(Signature)

        // Generated twice from the same schema, once inside the messages and once by itself.

        private static XMLDSig.SignatureType? Map(SignatureType? Signature)

            => Signature is null
                   ? null
                   : new (Signature.Id,
                          new (Signature.SignedInfo.Id,
                               new (Signature.SignedInfo.CanonicalizationMethod.Algorithm, Signature.SignedInfo.CanonicalizationMethod.ANY),
                               new (Signature.SignedInfo.SignatureMethod.Algorithm, Signature.SignedInfo.SignatureMethod.HMACOutputLength, Signature.SignedInfo.SignatureMethod.ANY),
                               [.. Signature.SignedInfo.Reference.Select(reference => new XMLDSig.ReferenceType(
                                       reference.Id,
                                       reference.Type,
                                       reference.URI,
                                       reference.Transforms is null
                                           ? null
                                           : new ([.. reference.Transforms.Transform.Select(transform => new XMLDSig.TransformType(transform.Algorithm, transform.XPath, transform.ANY))]),
                                       new (reference.DigestMethod.Algorithm, reference.DigestMethod.ANY),
                                       reference.DigestValue
                                   ))]),
                          new (Signature.SignatureValue.Id, Signature.SignatureValue.Value),
                          KeyInfo: null,
                          Object:  null);

        private static SignatureType? Map(XMLDSig.SignatureType? Signature)

            => Signature is null
                   ? null
                   : new (Signature.Id,
                          new (Signature.SignedInfo.Id,
                               new (Signature.SignedInfo.CanonicalizationMethod.Algorithm, Signature.SignedInfo.CanonicalizationMethod.ANY),
                               new (Signature.SignedInfo.SignatureMethod.Algorithm, Signature.SignedInfo.SignatureMethod.HMACOutputLength, Signature.SignedInfo.SignatureMethod.ANY),
                               [.. Signature.SignedInfo.Reference.Select(reference => new ReferenceType(
                                       reference.Id,
                                       reference.Type,
                                       reference.URI,
                                       reference.Transforms is null
                                           ? null
                                           : new ([.. reference.Transforms.Transform.Select(transform => new TransformType(transform.Algorithm, transform.XPath, transform.ANY))]),
                                       new (reference.DigestMethod.Algorithm, reference.DigestMethod.ANY),
                                       reference.DigestValue
                                   ))]),
                          new (Signature.SignatureValue.Id, Signature.SignatureValue.Value),
                          KeyInfo: null,
                          Object:  null);

        #endregion

    }

}
