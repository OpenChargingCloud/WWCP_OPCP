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

using cloud.charging.open.protocols.ISO15118_2;
using cloud.charging.open.protocols.ISO15118_2.Generated;

using XMLDSig = cloud.charging.open.protocols.ISO15118_20.XMLDSig.Generated;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118
{

    /// <summary>
    /// The certificate installation of ISO 15118-2 (§8.4.3.11), signed as of §7.9.2.4.
    /// </summary>
    internal static class ISO15118_2Messages
    {

        #region Data

        private static readonly XNamespace  MsgDef                = "urn:iso:15118:2:2013:MsgDef";
        private static readonly XNamespace  MsgBody               = "urn:iso:15118:2:2013:MsgBody";
        private static readonly XNamespace  MsgDataTypes          = "urn:iso:15118:2:2013:MsgDataTypes";

        private const           Int32       MaximumSubCAs         = 2;
        private const           Int32       MaximumCertificate    = 800;
        private const           Int32       MaximumFaultMessage   = 64;

        #endregion


        #region ReadRequest(EXI)

        /// <summary>
        /// Read what a vehicle asked for.
        /// </summary>
        /// <param name="EXI">A message of a vehicle.</param>
        /// <returns>The request, or nothing when this is none of ISO 15118-2.</returns>
        /// <exception cref="Exception">When it is one, but not an acceptable one.</exception>
        internal static CertificateInstallationRequest? ReadRequest(Byte[] EXI)
        {

            V2G_Message message;

            try
            {
                if (Iso2Codec.DecodeAny(EXI, out _) is not V2G_Message { Body.BodyElement: CertificateInstallationReqType } decoded)
                    return null;
                message = decoded;
            }
            catch
            {
                return null;
            }

            var request  = (CertificateInstallationReqType) message.Body.BodyElement!;
            var vehicle  = PnCCertificate.FromDER(request.OEMProvisioningCert);

            // [V2G2-893], [V2G2-894]
            SignedXML.Verify(
                Map(message.Header.Signature),
                () => V2GSignature.SignedInfoFragment(message.Header.Signature!.SignedInfo),
                vehicle,
                [ (request.Id, SignedXML.EncodeEXI((buffer, out length) => Iso2Codec.EncodeFragment_CertificateInstallationReq(request, buffer, out length))) ]
            );

            return new CertificateInstallationRequest(
                       PCID.TryParse(vehicle.CommonName) ?? throw new FormatException($"The provisioning certificate is one of '{vehicle.CommonName}', which is not a PCID!"),
                       vehicle,
                       [],
                       [.. request.ListOfRootCertificateIDs.RootCertificateID.Select(root => new V2GRootCertificateId(root.X509IssuerName, root.X509SerialNumber.ToString()))],
                       [],
                       SessionId:           message.Header.SessionID,
                       XSDMsgDefNamespace:  XSD_MsgDefNamespace.ISO15118_2
                   );

        }

        #endregion

        #region Sign(ContractData, EMAId, SignerCertificate, SigningKey, SignerSubCAs)

        /// <summary>
        /// Sign contract data for a vehicle that speaks ISO 15118-2.
        /// </summary>
        internal static Byte[] Sign(ContractData                 ContractData,
                                    EMA_Id                       EMAId,
                                    PnCCertificate               SignerCertificate,
                                    AsymmetricKeyParameter       SigningKey,
                                    IEnumerable<PnCCertificate>  SignerSubCAs)
        {

            SignedXML.RequireLength("The encrypted private key",  ContractData.ContractSignatureEncryptedPrivateKey, 48);
            SignedXML.RequireLength("The DH public key",          ContractData.DHPublicKey,                          65);
            SignedXML.RequireChain (ContractData.ContractCertificate,  ContractData.SubCAs,  MaximumSubCAs,  MaximumCertificate);
            SignedXML.RequireChain (SignerCertificate,                 SignerSubCAs,         MaximumSubCAs,  MaximumCertificate);

            var response   = new CertificateInstallationResType(
                                 ResponseCode.OK,
                                 ChainOf(null,  SignerCertificate,                 SignerSubCAs),
                                 ChainOf("ID1", ContractData.ContractCertificate,  ContractData.SubCAs),
                                 new ContractSignatureEncryptedPrivateKeyType("ID2", ContractData.ContractSignatureEncryptedPrivateKey),
                                 new DiffieHellmanPublickeyType              ("ID3", ContractData.DHPublicKey),
                                 new EMAIDType                               ("ID4", EMAId.ToString())
                             );

            var signature  = SignedXML.Sign(SigningKey, SignerCertificate, SignedElementsOf(response));

            // As Hubject writes it, and thus without a session: there is none yet.
            return SignedXML.Write(
                       new XElement(MsgDef + "V2G_Message",
                           new XAttribute(XNamespace.Xmlns + "v2gci_b",  MsgBody),
                           new XAttribute(XNamespace.Xmlns + "v2gci_t",  MsgDataTypes),
                           new XAttribute(XNamespace.Xmlns + "xmlsig",   SignedXML.DSig),
                           new XElement(MsgDef + "Header",
                               SignedXML.ToXML(signature)),
                           new XElement(MsgDef + "Body",
                               new XElement(MsgBody + "CertificateInstallationRes",
                                   new XElement(MsgBody + "ResponseCode", response.ResponseCode.ToString()),
                                   ToXML("SAProvisioningCertificateChain",        response.SAProvisioningCertificateChain),
                                   ToXML("ContractSignatureCertChain",            response.ContractSignatureCertChain),
                                   ToXML("ContractSignatureEncryptedPrivateKey",  response.ContractSignatureEncryptedPrivateKey.Id,  Convert.ToBase64String(response.ContractSignatureEncryptedPrivateKey.Value)),
                                   ToXML("DHpublickey",                           response.DHpublickey.                         Id,  Convert.ToBase64String(response.DHpublickey.Value)),
                                   ToXML("eMAID",                                 response.EMAID.                               Id,  response.EMAID.Value)
                               )))
                   );

        }

        #endregion

        #region Read(Root)

        /// <summary>
        /// Read signed contract data, and verify it.
        /// </summary>
        /// <param name="Root">A V2G message.</param>
        /// <exception cref="Exception">When it is not acceptable.</exception>
        internal static SignedContractMessage Read(XElement Root)
        {

            if (Root.Name != MsgDef + "V2G_Message")
                throw new FormatException($"<{Root.Name.LocalName}> is not a message of ISO 15118!");

            var body          = Root.Child(MsgDef + "Body").Child(MsgBody + "CertificateInstallationRes");
            var contractKey   = body.Child(MsgBody + "ContractSignatureEncryptedPrivateKey");
            var dhPublicKey   = body.Child(MsgBody + "DHpublickey");
            var eMAID         = body.Child(MsgBody + "eMAID");

            var response      = new CertificateInstallationResType(
                                    ResponseCode.OK,
                                    ReadChain(body.Child(MsgBody + "SAProvisioningCertificateChain"), IsSigned: false),
                                    ReadChain(body.Child(MsgBody + "ContractSignatureCertChain"),     IsSigned: true),
                                    new ContractSignatureEncryptedPrivateKeyType(contractKey.Id(MsgDataTypes), Convert.FromBase64String(contractKey.Value)),
                                    new DiffieHellmanPublickeyType              (dhPublicKey.Id(MsgDataTypes), Convert.FromBase64String(dhPublicKey.Value)),
                                    new EMAIDType                               (eMAID.      Id(MsgDataTypes), eMAID.Value)
                                );

            var signature     = Map(SignedXML.ReadSignature(Root.Child(MsgDef + "Header")));
            var signer        = PnCCertificate.FromDER(response.SAProvisioningCertificateChain.Certificate);

            // [V2G2-896]
            SignedXML.Verify(
                Map(signature),
                () => V2GSignature.SignedInfoFragment(signature!.SignedInfo),
                signer,
                SignedElementsOf(response)
            );

            return new SignedContractMessage(

                       ContractDataFrom(response),
                       signer,
                       [.. SubCAsOf(response.SAProvisioningCertificateChain)],

                       // The same session as in the example of the specification when there is none.
                       sessionId => Encode(new V2G_Message(
                                               new MessageHeaderType(sessionId ?? [ 0x00 ], Notification: null, signature),
                                               new BodyType(response)
                                           ))

                   );

        }

        #endregion

        #region NothingInstalled(SessionId, Reason)

        /// <summary>
        /// A response saying that there is no contract.
        /// </summary>
        /// <remarks>
        /// The schema wants all of the certificates and keys even so. Hubject's service, in the
        /// example of the specification, puts one zero into each of them.
        /// </remarks>
        internal static Byte[] NothingInstalled(Byte[]? SessionId, String Reason)

            => Encode(new V2G_Message(
                          new MessageHeaderType(
                              SessionId ?? [ 0x00 ],
                              new NotificationType(FaultCode.UnknownError, Reason.Length > MaximumFaultMessage ? Reason[..MaximumFaultMessage] : Reason),
                              Signature: null
                          ),
                          new BodyType(new CertificateInstallationResType(
                              ResponseCode.FAILED_NoCertificateAvailable,
                              new CertificateChainType(null, [ 0x00 ], SubCertificates: null),
                              new CertificateChainType(null, [ 0x00 ], SubCertificates: null),
                              new ContractSignatureEncryptedPrivateKeyType("0", [ 0x00 ]),
                              new DiffieHellmanPublickeyType              ("0", [ 0x00 ]),
                              new EMAIDType                               ("0", "0")
                          ))
                      ));

        #endregion


        #region (private) Encode          (Message)

        private static Byte[] Encode(V2G_Message Message)

            => SignedXML.EncodeEXI((buffer, out length) => Message.TryEncode(buffer, out length));

        #endregion

        #region (private) SignedElementsOf(Response)

        /// <summary>
        /// The four elements a provisioning service signs ([V2G2-896]).
        /// </summary>
        private static IEnumerable<(String, Byte[])> SignedElementsOf(CertificateInstallationResType Response)

            => [
                   (Response.ContractSignatureCertChain.Id!,
                    SignedXML.EncodeEXI((buffer, out length) => Iso2Codec.EncodeFragment_ContractSignatureCertChain(Response.ContractSignatureCertChain, buffer, out length))),

                   (Response.ContractSignatureEncryptedPrivateKey.Id,
                    SignedXML.EncodeEXI((buffer, out length) => Iso2Codec.EncodeFragment_ContractSignatureEncryptedPrivateKey(Response.ContractSignatureEncryptedPrivateKey, buffer, out length))),

                   (Response.DHpublickey.Id,
                    SignedXML.EncodeEXI((buffer, out length) => Iso2Codec.EncodeFragment_DHpublickey(Response.DHpublickey, buffer, out length))),

                   (Response.EMAID.Id,
                    SignedXML.EncodeEXI((buffer, out length) => Iso2Codec.EncodeFragment_eMAID(Response.EMAID, buffer, out length)))
               ];

        #endregion

        #region (private) ContractDataFrom(Response)

        private static ContractData ContractDataFrom(CertificateInstallationResType Response)
        {

            var certificate  = PnCCertificate.FromDER(Response.ContractSignatureCertChain.Certificate);
            var emaId        = EMA_Id.TryParse(Response.EMAID.Value)
                                   ?? throw new FormatException($"'{Response.EMAID.Value}' is not an EMAID!");

            // The vehicle believes the one, and the charging station the other.
            if (EMA_Id.TryParse(certificate.CommonName) is { } commonName && commonName != emaId)
                throw new FormatException($"It is signed for the contract '{emaId}', but its certificate is one of '{commonName}'!");

            return SignedChain.ContractDataFrom(certificate,
                                                SubCAsOf(Response.ContractSignatureCertChain),
                                                Response.ContractSignatureEncryptedPrivateKey.Value,
                                                Response.DHpublickey.Value,
                                                emaId);

        }

        #endregion

        #region (private) Certificate chains

        private static CertificateChainType ChainOf(String?                      Id,
                                                    PnCCertificate               Certificate,
                                                    IEnumerable<PnCCertificate>  SubCAs)

            => new (Id,
                    Certificate.DER,
                    SubCAs.Any()
                        ? new SubCertificatesType([.. SubCAs.Select(subCA => subCA.DER)])
                        : null);

        private static IEnumerable<PnCCertificate> SubCAsOf(CertificateChainType Chain)

            => Chain.SubCertificates?.Certificate.Select(PnCCertificate.FromDER) ?? [];

        private static CertificateChainType ReadChain(XElement Chain, Boolean IsSigned)

            => new (IsSigned ? Chain.Id(MsgDataTypes) : null,
                    Chain.Bytes(MsgDataTypes + "Certificate"),
                    Chain.Element(MsgDataTypes + "SubCertificates") is { } subCertificates
                        ? new SubCertificatesType([.. subCertificates.Elements(MsgDataTypes + "Certificate").Select(certificate => Convert.FromBase64String(certificate.Value))])
                        : null);

        private static XElement ToXML(String Name, CertificateChainType Chain)

            => new (MsgBody + Name,
                    Chain.Id is not null
                        ? new XAttribute(MsgDataTypes + "Id", Chain.Id)
                        : null,
                    new XElement(MsgDataTypes + "Certificate", Convert.ToBase64String(Chain.Certificate)),
                    Chain.SubCertificates is not null
                        ? new XElement(MsgDataTypes + "SubCertificates",
                              Chain.SubCertificates.Certificate.Select(certificate => new XElement(MsgDataTypes + "Certificate", Convert.ToBase64String(certificate))))
                        : null);

        private static XElement ToXML(String Name, String Id, String Value)

            => new (MsgBody + Name,
                    new XAttribute(MsgDataTypes + "Id", Id),
                    Value);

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
