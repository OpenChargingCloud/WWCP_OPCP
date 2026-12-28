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

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// What a leaf certificate of the Plug&amp;Charge PKI is for, as far as the certificate says so.
    ///
    /// Its common name is the identifier of a thing. What kind of thing is in two other places: the
    /// domain component of its subject, and what its key may be used for.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Hermod's certificate factory issues TLS client and server certificates. It gives a subject a
    /// common name and nothing else, and a server certificate the common name as DNS name, which an
    /// EVSEID is not. So leaf certificates are put together here; roots and sub-CAs still come from
    /// Hermod.
    /// </para>
    /// <para>
    /// The authority decides what goes in here and never the request: a certificate signing request
    /// that names a domain component does not get it.
    /// </para>
    /// </remarks>
    /// <param name="DomainComponent">The domain component of the subject, or null for none.</param>
    /// <param name="ExtendedKeyUsages">What the key may be used for in TLS, or nothing when it is not for TLS.</param>
    /// <param name="AgreesKeys">Whether secrets are agreed with this key, where its kind can do that.</param>
    public sealed record V2GLeafProfile(String?                    DomainComponent,
                                        IEnumerable<KeyPurposeID>  ExtendedKeyUsages,
                                        Boolean                    AgreesKeys)
    {

        #region Data

        /// <summary>
        /// The domain component that marks a certificate provisioning service. Vehicles and the
        /// contract certificate pool accept contract data only from a certificate that has it.
        /// </summary>
        public const String CertificateProvisioningService = "CPS";


        /// <summary>
        /// A charging station. It is the server of the TLS connection a vehicle opens.
        /// </summary>
        public static readonly V2GLeafProfile  ChargingStation     = new ("CPO",      [ KeyPurposeID.id_kp_serverAuth ],  true);

        /// <summary>
        /// The certificate a vehicle is born with. Its contract keys are wrapped against it.
        /// </summary>
        public static readonly V2GLeafProfile  Provisioning        = new ("OEM",      [ KeyPurposeID.id_kp_clientAuth ],  true);

        /// <summary>
        /// A vehicle as the client of a TLS connection, which ISO 15118-20 added.
        /// </summary>
        public static readonly V2GLeafProfile  Vehicle             = new ("Vehicle",  [ KeyPurposeID.id_kp_clientAuth ],  true);

        /// <summary>
        /// A contract.
        /// </summary>
        public static readonly V2GLeafProfile  Contract            = new ("MO",       [ KeyPurposeID.id_kp_clientAuth ],  true);

        /// <summary>
        /// Whoever signs contract data. It signs and does nothing else, least of all TLS.
        /// </summary>
        public static readonly V2GLeafProfile  ContractDataSigner  = new (CertificateProvisioningService, [],             false);

        /// <summary>
        /// Anything else.
        /// </summary>
        public static readonly V2GLeafProfile  Other               = new (null,       [ KeyPurposeID.id_kp_clientAuth ],  false);

        #endregion


        #region (static) For(CAType)

        /// <summary>
        /// What the given kind of authority issues.
        /// </summary>
        /// <param name="CAType">A kind of certification authority.</param>
        public static V2GLeafProfile For(CA_Type CAType)
        {

            if (CAType == CA_Type.CPO)  return ChargingStation;
            if (CAType == CA_Type.OEM)  return Provisioning;
            if (CAType == CA_Type.VEH)  return Vehicle;
            if (CAType == CA_Type.MO)   return Contract;
            if (CAType == CA_Type.CPS)  return ContractDataSigner;

            return Other;

        }

        #endregion


        #region Issue(CommonName, PublicKey, Issuer, LifeTime)

        /// <summary>
        /// Issue a leaf certificate.
        /// </summary>
        /// <param name="CommonName">The subject - in ISO 15118, the identifier itself.</param>
        /// <param name="PublicKey">The subject's public key.</param>
        /// <param name="Issuer">The authority to issue it.</param>
        /// <param name="LifeTime">How long it is valid. It never outlives its issuer.</param>
        public PnCCertificate Issue(String                  CommonName,
                                    AsymmetricKeyParameter  PublicKey,
                                    IssuedCertificate       Issuer,
                                    TimeSpan                LifeTime)
        {

            var issuer = Issuer.Certificate.BouncyCastleCertificate;

            if (!Issuer.Certificate.IsCertificateAuthority)
                throw new ArgumentException($"'{Issuer.Certificate.CommonName}' is not a certification authority!", nameof(Issuer));

            if (LifeTime <= TimeSpan.Zero)
                throw new ArgumentException("A certificate has to be valid for some time!", nameof(LifeTime));

            var now        = DateTime.UtcNow;
            var notAfter   = now + LifeTime;
            var issuerEnd  = issuer.NotAfter.ToUniversalTime();

            // Built from its parts and not from a text: what is in a common name stays in it.
            List<DerObjectIdentifier> names   = [ X509Name.CN ];
            List<String>              values  = [ CommonName  ];

            if (DomainComponent is not null)
            {
                names. Add(X509Name.DC);
                values.Add(DomainComponent);
            }

            var generator  = new X509V3CertificateGenerator();

            generator.SetSerialNumber(PKIFactory.RandomSerial());
            generator.SetIssuerDN    (issuer.SubjectDN);
            generator.SetSubjectDN   (new X509Name(names, values));
            generator.SetPublicKey   (PublicKey);
            generator.SetNotBefore   (now.AddMinutes(-5));     // tolerates a clock that is a little behind
            generator.SetNotAfter    (notAfter < issuerEnd ? notAfter : issuerEnd);

            // ISO 15118-20 wants the short form ([V2G20-1852]) and builds on it: ContractKeyCrypto.AdditionalData.
            generator.AddExtension(X509Extensions.SubjectKeyIdentifier,    false, PublicKey is ECPublicKeyParameters { Parameters.Curve.FieldSize: <= 256 }
                                                                                      ? X509ExtensionUtilities.CreateSubjectKeyIdentifier         (PublicKey)
                                                                                      : X509ExtensionUtilities.CreateTruncatedSubjectKeyIdentifier(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(PublicKey)));
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier,  false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuer));
            generator.AddExtension(X509Extensions.BasicConstraints,        true,  new BasicConstraints(false));

            // An Ed448 key can only sign. ContractKeyCrypto says how one is still agreed with.
            generator.AddExtension(X509Extensions.KeyUsage,                true,  new KeyUsage(
                                                                                      AgreesKeys && PublicKey is ECPublicKeyParameters
                                                                                          ? KeyUsage.DigitalSignature | KeyUsage.KeyAgreement
                                                                                          : KeyUsage.DigitalSignature
                                                                                  ));

            if (ExtendedKeyUsages.Any())
                generator.AddExtension(X509Extensions.ExtendedKeyUsage,    false, new ExtendedKeyUsage([.. ExtendedKeyUsages]));

            return PnCCertificate.From(
                       generator.Generate(
                           new Asn1SignatureFactory(
                               SignatureNameOf(Issuer.PrivateKey),
                               Issuer.PrivateKey
                           )
                       )
                   );

        }

        #endregion

        #region (private, static) SignatureNameOf(IssuerKey)

        /// <summary>
        /// The signature an authority with the given key makes: with a hash as strong as its curve.
        /// </summary>
        private static String SignatureNameOf(AsymmetricKeyParameter IssuerKey)

            => IssuerKey switch {
                   ECKeyParameters { Parameters.Curve.FieldSize: > 384 }  => "SHA512withECDSA",
                   ECKeyParameters { Parameters.Curve.FieldSize: > 256 }  => "SHA384withECDSA",
                   _                                                      => OCSPResponder.SignatureAlgorithmNameOf(IssuerKey)
               };

        #endregion

    }

}
