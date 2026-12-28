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

using System.Xml;
using System.Xml.Linq;
using System.Security.Cryptography;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

using cloud.charging.open.protocols.ISO15118_20.XMLDSig.Generated;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118
{

    /// <summary>
    /// How ISO 15118 uses XMLDSig, which is the same in both of its generations: every signed element
    /// is digested as an EXI fragment, and so is the list of these digests that is signed in the end.
    /// </summary>
    /// <remarks>
    /// That list is encoded with the schema of XMLDSig alone ([V2G2-1020], [V2G20-1449]), and not with
    /// the one of the message it stands in. The two differ in a few bits, and cbexigen and what is
    /// built upon it use the latter. This writes the former, as Hubject does, and reads both.
    /// </remarks>
    internal static class SignedXML
    {

        #region Data

        /// <summary>The namespace of XMLDSig.</summary>
        internal static readonly XNamespace  DSig              = "http://www.w3.org/2000/09/xmldsig#";

        private const            String      CanonicalEXI      = "http://www.w3.org/TR/canonical-exi/";

        private const            String      ECDSA_SHA256      = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
        private const            String      ECDSA_SHA512      = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
        private const            String      SHA256Digest      = "http://www.w3.org/2001/04/xmlenc#sha256";
        private const            String      SHA512Digest      = "http://www.w3.org/2001/04/xmlenc#sha512";

        /// <summary>
        /// The largest message anybody has a reason to send: certificates have at most 1600 bytes, and
        /// there are never more than ten of them.
        /// </summary>
        private const            Int32       MaximumLength     = 1 << 18;

        #endregion


        #region EncodeEXI(Encoder)

        /// <summary>
        /// An EXI encoder of WWCP_ISO15118. It throws when the buffer is too small.
        /// </summary>
        internal delegate Boolean EXIEncoder(Span<Byte> Buffer, out Int32 Length);

        /// <summary>
        /// Encode something whose length nobody knows beforehand.
        /// </summary>
        /// <param name="Encoder">An encoder.</param>
        internal static Byte[] EncodeEXI(EXIEncoder Encoder)
        {

            for (var size = 1 << 13; size <= MaximumLength; size *= 2)
            {

                var buffer = new Byte[size];

                try
                {
                    if (Encoder(buffer, out var length))
                        return buffer[..length];
                }
                catch (Exception e) when (e is IndexOutOfRangeException or ArgumentException)
                { }

            }

            throw new NotSupportedException("This is too large for an ISO 15118 message!");

        }

        #endregion

        #region Sign  (SigningKey, SignerCertificate, Elements)

        /// <summary>
        /// Sign the given elements.
        /// </summary>
        /// <param name="SigningKey">The key to sign with.</param>
        /// <param name="SignerCertificate">The certificate of that key.</param>
        /// <param name="Elements">The identification and the EXI fragment of each element, in the order to list them.</param>
        internal static SignatureType Sign(AsymmetricKeyParameter                            SigningKey,
                                           PnCCertificate                                    SignerCertificate,
                                           params IEnumerable<(String Id, Byte[] Fragment)>  Elements)
        {

            var isP256      = SignerCertificate.SignatureAlgorithm == SignatureAlgorithm.secp256r1;

            var signedInfo  = new SignedInfoType(
                                  Id:                      null,
                                  CanonicalizationMethod:  new CanonicalizationMethodType(CanonicalEXI, ANY: null),
                                  SignatureMethod:         new SignatureMethodType(isP256 ? ECDSA_SHA256 : ECDSA_SHA512,
                                                                                   HMACOutputLength:  null,
                                                                                   ANY:               null),
                                  Reference:               [.. Elements.Select(element => new ReferenceType(
                                                                   Id:            null,
                                                                   Type:          null,
                                                                   URI:           "#" + element.Id,
                                                                   Transforms:    new TransformsType([ new TransformType(CanonicalEXI, XPath: null, ANY: null) ]),
                                                                   DigestMethod:  new DigestMethodType(isP256 ? SHA256Digest : SHA512Digest, ANY: null),
                                                                   DigestValue:   isP256
                                                                                      ? SHA256.HashData(element.Fragment)
                                                                                      : SHA512.HashData(element.Fragment)
                                                               ))]
                              );

            var octets      = OctetsOf(signedInfo);
            var signer      = SignerUtilities.GetSigner(SignerNameOf(signedInfo));
            signer.Init(true, SigningKey);
            signer.BlockUpdate(octets, 0, octets.Length);

            var signature   = new SignatureType(
                                  Id:              null,
                                  SignedInfo:      signedInfo,
                                  SignatureValue:  new SignatureValueType(null, signer.GenerateSignature()),
                                  KeyInfo:         null,
                                  Object:          null
                              );

            // Every vehicle would notice, and none could say so.
            if (!IsSignedBy(signature, octets, SignerCertificate))
                throw new ArgumentException($"The given key is not the one of '{SignerCertificate.CommonName}'!", nameof(SigningKey));

            return signature;

        }

        #endregion

        #region Verify(Signature, OtherOctets, SignerCertificate, Elements)

        /// <summary>
        /// Verify that the given certificate signed the given elements, all of them and nothing else.
        /// </summary>
        /// <param name="Signature">A signature.</param>
        /// <param name="OtherOctets">What was signed, had the schema of the message been used to encode it.</param>
        /// <param name="SignerCertificate">The certificate that is said to have signed.</param>
        /// <param name="Elements">The identification and the EXI fragment of each element that has to be signed.</param>
        /// <exception cref="CryptographicException">When it did not.</exception>
        internal static void Verify(SignatureType?                                    Signature,
                                    Func<Byte[]>                                      OtherOctets,
                                    PnCCertificate                                    SignerCertificate,
                                    params IEnumerable<(String Id, Byte[] Fragment)>  Elements)
        {

            if (Signature is null)
                throw new CryptographicException("It is not signed!");

            var signedInfo  = Signature.SignedInfo;
            var elements    = Elements.ToArray();

            if (!IsCanonicalEXI(signedInfo.CanonicalizationMethod.Algorithm) ||
                 signedInfo.Reference.Any(reference => reference.Transforms?.Transform.Any(transform => !IsCanonicalEXI(transform.Algorithm)) == true))
            {
                throw new CryptographicException("Its signature is not made over EXI!");
            }

            if (signedInfo.Reference.Count != elements.Length ||
                elements.Select(element => element.Id).Distinct(StringComparer.Ordinal).Count() != elements.Length)
            {
                throw new CryptographicException($"Its signature covers {signedInfo.Reference.Count} elements, and not the {elements.Length} it has to!");
            }

            foreach (var (id, fragment) in elements)
            {

                var reference  = signedInfo.Reference.FirstOrDefault(reference => String.Equals(reference.URI, "#" + id, StringComparison.Ordinal))
                                     ?? throw new CryptographicException($"Its signature does not cover '{id}'!");

                var digest     = reference.DigestMethod.Algorithm switch {
                                     SHA256Digest  => SHA256.HashData(fragment),
                                     SHA512Digest  => SHA512.HashData(fragment),
                                     var other     => throw new CryptographicException($"Its signature uses an unknown digest: '{other}'!")
                                 };

                if (!CryptographicOperations.FixedTimeEquals(digest, reference.DigestValue))
                    throw new CryptographicException($"'{id}' is not what was signed!");

            }

            if (!IsSignedBy(Signature, OctetsOf(signedInfo), SignerCertificate) &&
                !IsSignedBy(Signature, OtherOctets(),        SignerCertificate))
            {
                throw new CryptographicException($"Its signature is not one of '{SignerCertificate.CommonName}'!");
            }

        }

        #endregion


        #region (private) OctetsOf      (SignedInfo)

        private static Byte[] OctetsOf(SignedInfoType SignedInfo)

            => EncodeEXI((buffer, out length) => XmlDsigCodec.EncodeFragment_SignedInfo(SignedInfo, buffer, out length));

        #endregion

        #region (private) IsCanonicalEXI(Algorithm)

        private static Boolean IsCanonicalEXI(String Algorithm)

            => String.Equals(Algorithm.TrimEnd('/'), CanonicalEXI.TrimEnd('/'), StringComparison.Ordinal);

        #endregion

        #region (private) SignerNameOf  (SignedInfo)

        // PLAIN: the two halves of the signature one after the other, as XMLDSig has them, and not in ASN.1.
        private static String SignerNameOf(SignedInfoType SignedInfo)

            => SignedInfo.SignatureMethod.Algorithm switch {
                   ECDSA_SHA256  => "SHA-256withPLAIN-ECDSA",
                   ECDSA_SHA512  => "SHA-512withPLAIN-ECDSA",
                   var other     => throw new CryptographicException($"Its signature uses an unknown algorithm: '{other}'!")
               };

        #endregion

        #region (private) IsSignedBy    (Signature, Octets, SignerCertificate)

        private static Boolean IsSignedBy(SignatureType   Signature,
                                          Byte[]          Octets,
                                          PnCCertificate  SignerCertificate)
        {

            var verifier = SignerUtilities.GetSigner(SignerNameOf(Signature.SignedInfo));

            try
            {
                verifier.Init(false, SignerCertificate.BouncyCastleCertificate.GetPublicKey());
                verifier.BlockUpdate(Octets, 0, Octets.Length);
                return verifier.VerifySignature(Signature.SignatureValue.Value);
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or InvalidKeyException or CryptoException or FormatException)
            {
                return false;    // another kind of key, or a signature of another length
            }

        }

        #endregion


        #region Parse (XML)

        /// <summary>
        /// Parse an XML document of a stranger: no document type, and thus no entities, and nothing
        /// that is fetched from anywhere.
        /// </summary>
        /// <param name="XML">An XML document.</param>
        internal static XElement Parse(Byte[] XML)
        {

            using var reader = XmlReader.Create(
                                   new MemoryStream(XML),
                                   new XmlReaderSettings {
                                       DtdProcessing            = DtdProcessing.Prohibit,
                                       XmlResolver              = null,
                                       MaxCharactersInDocument  = MaximumLength
                                   }
                               );

            return XDocument.Load(reader).Root!;

        }

        #endregion

        #region Write (Root)

        /// <summary>
        /// Write an XML document in UTF-8.
        /// </summary>
        /// <param name="Root">Its root element.</param>
        internal static Byte[] Write(XElement Root)
        {

            using var stream = new MemoryStream();

            using (var writer = XmlWriter.Create(stream, new XmlWriterSettings { Encoding = new System.Text.UTF8Encoding(false) }))
                new XDocument(new XDeclaration("1.0", "UTF-8", "yes"), Root).Save(writer);

            return stream.ToArray();

        }

        #endregion

        #region Child / Text / Bytes (Parent, Name)

        /// <summary>
        /// The one child element of the given name.
        /// </summary>
        internal static XElement Child(this XElement Parent, XName Name)

            => Parent.Elements(Name).Take(2).ToArray() is [ var child ]
                   ? child
                   : throw new FormatException($"There is not exactly one <{Name.LocalName}> in <{Parent.Name.LocalName}>!");

        /// <summary>
        /// The binary content of the one child element of the given name.
        /// </summary>
        internal static Byte[] Bytes(this XElement Parent, XName Name)

            => Convert.FromBase64String(Parent.Child(Name).Value);

        /// <summary>
        /// The identification of an element, by which a signature refers to it.
        /// </summary>
        internal static String Id(this XElement Element, XNamespace Namespace)

            => (String?) Element.Attribute(Namespace + "Id") ??
               (String?) Element.Attribute("Id")             ??
               throw new FormatException($"<{Element.Name.LocalName}> has no Id!");

        #endregion

        #region ToXML       (Signature)

        /// <summary>
        /// The XML representation of a signature.
        /// </summary>
        /// <param name="Signature">A signature made by <see cref="Sign"/>.</param>
        internal static XElement ToXML(SignatureType Signature)

            => new (DSig + "Signature",
                    new XElement(DSig + "SignedInfo",
                        new XElement(DSig + "CanonicalizationMethod",  new XAttribute("Algorithm", Signature.SignedInfo.CanonicalizationMethod.Algorithm)),
                        new XElement(DSig + "SignatureMethod",         new XAttribute("Algorithm", Signature.SignedInfo.SignatureMethod.       Algorithm)),
                        Signature.SignedInfo.Reference.Select(reference =>
                            new XElement(DSig + "Reference",
                                new XAttribute("URI", reference.URI!),
                                new XElement(DSig + "Transforms",
                                    reference.Transforms!.Transform.Select(transform =>
                                        new XElement(DSig + "Transform", new XAttribute("Algorithm", transform.Algorithm)))),
                                new XElement(DSig + "DigestMethod",    new XAttribute("Algorithm", reference.DigestMethod.Algorithm)),
                                new XElement(DSig + "DigestValue",     Convert.ToBase64String(reference.DigestValue))
                            ))
                    ),
                    new XElement(DSig + "SignatureValue", Convert.ToBase64String(Signature.SignatureValue.Value)));

        #endregion

        #region ReadSignature(Header)

        /// <summary>
        /// Read the signature in the header of a message, if there is one.
        /// </summary>
        /// <param name="Header">The header of a message.</param>
        internal static SignatureType? ReadSignature(XElement Header)
        {

            if (Header.Element(DSig + "Signature") is null)
                return null;

            var signature   = Header.   Child(DSig + "Signature");
            var signedInfo  = signature.Child(DSig + "SignedInfo");

            static String AlgorithmOf(XElement Element)
                => (String?) Element.Attribute("Algorithm") ?? throw new FormatException($"<{Element.Name.LocalName}> names no algorithm!");

            return new SignatureType(
                       Id:              (String?) signature.Attribute("Id"),
                       SignedInfo:      new SignedInfoType(
                                            Id:                      (String?) signedInfo.Attribute("Id"),
                                            CanonicalizationMethod:  new CanonicalizationMethodType(AlgorithmOf(signedInfo.Child(DSig + "CanonicalizationMethod")), ANY: null),
                                            SignatureMethod:         new SignatureMethodType(AlgorithmOf(signedInfo.Child(DSig + "SignatureMethod")), HMACOutputLength: null, ANY: null),
                                            Reference:               [.. signedInfo.Elements(DSig + "Reference").Select(reference => new ReferenceType(
                                                                             Id:            (String?) reference.Attribute("Id"),
                                                                             Type:          (String?) reference.Attribute("Type"),
                                                                             URI:           (String?) reference.Attribute("URI"),
                                                                             Transforms:    reference.Element(DSig + "Transforms") is { } transforms
                                                                                                ? new TransformsType([.. transforms.Elements(DSig + "Transform").
                                                                                                                             Select(transform => new TransformType(AlgorithmOf(transform), XPath: null, ANY: null))])
                                                                                                : null,
                                                                             DigestMethod:  new DigestMethodType(AlgorithmOf(reference.Child(DSig + "DigestMethod")), ANY: null),
                                                                             DigestValue:   reference.Bytes(DSig + "DigestValue")
                                                                         ))]
                                        ),
                       SignatureValue:  new SignatureValueType((String?) signature.Child(DSig + "SignatureValue").Attribute("Id"),
                                                               signature.Bytes(DSig + "SignatureValue")),
                       KeyInfo:         null,
                       Object:          null
                   );

        }

        #endregion


        #region RequireLength(What, Bytes, Length)

        /// <summary>
        /// Refuse to sign what has another length than ISO 15118 gives it.
        /// </summary>
        internal static void RequireLength(String What, Byte[] Bytes, Int32 Length)
        {
            if (Bytes.Length != Length)
                throw new NotSupportedException($"{What} has {Bytes.Length} bytes, and ISO 15118 wants {Length}!");
        }

        #endregion

        #region RequireChain (Certificate, SubCAs, MaximumSubCAs, MaximumLength)

        /// <summary>
        /// Refuse to sign or to send a chain that does not fit into a message.
        /// </summary>
        internal static void RequireChain(PnCCertificate               Certificate,
                                          IEnumerable<PnCCertificate>  SubCAs,
                                          Int32                        MaximumSubCAs,
                                          Int32                        MaximumLength)
        {

            var subCAs = SubCAs.ToArray();

            if (subCAs.Length > MaximumSubCAs)
                throw new NotSupportedException($"ISO 15118 has room for {MaximumSubCAs} certification authorities above '{Certificate.CommonName}', not for {subCAs.Length}!");

            foreach (var certificate in subCAs.Prepend(Certificate))
                if (certificate.DER.Length > MaximumLength)
                    throw new NotSupportedException($"The certificate of '{certificate.CommonName}' has {certificate.DER.Length} bytes, and ISO 15118 has room for {MaximumLength}!");

        }

        #endregion

    }

}
