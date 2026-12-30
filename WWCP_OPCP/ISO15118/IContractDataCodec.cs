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

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// What a vehicle asked for when it plugged in.
    /// </summary>
    /// <param name="PCID">The vehicle, from the provisioning certificate it presented.</param>
    /// <param name="ProvisioningCertificate">
    /// The certificate the request was signed with. The codec has verified that signature, and nothing
    /// else about it: whether a manufacturer issued it is for the pool to find out.
    /// </param>
    /// <param name="ProvisioningSubCAs">
    /// The authorities above that certificate, as far as the vehicle sent them. ISO 15118-2 has no
    /// field for them, so there it never does.
    /// </param>
    /// <param name="RootCertificateIds">
    /// The V2G roots the vehicle says it trusts. The pool answers with contract data anchored to
    /// one of them, because contract data anchored anywhere else is data this car cannot verify.
    /// </param>
    /// <param name="PrioritizedEMAIds">The contracts the vehicle would prefer, most preferred first.</param>
    /// <param name="MaximumContractCertificateChains">How many contracts the vehicle can take.</param>
    /// <param name="SessionId">The session the request was made in, which the response has to repeat.</param>
    /// <param name="XSDMsgDefNamespace">
    /// The generation of ISO 15118 the vehicle speaks, when the request says so. The answer has to be in
    /// the same one, and so has the contract: a vehicle can read no other.
    /// </param>
    public sealed record CertificateInstallationRequest(PCID                                PCID,
                                                        PnCCertificate                      ProvisioningCertificate,
                                                        IEnumerable<PnCCertificate>         ProvisioningSubCAs,
                                                        IEnumerable<V2GRootCertificateId>   RootCertificateIds,
                                                        IEnumerable<EMA_Id>                 PrioritizedEMAIds,
                                                        Byte                                MaximumContractCertificateChains   = 1,
                                                        Byte[]?                             SessionId                          = null,
                                                        XSD_MsgDefNamespace?                XSDMsgDefNamespace                 = null)
    {

        /// <summary>
        /// Whether a vehicle that asked like this can read what is written in the given generation of
        /// ISO 15118.
        /// </summary>
        /// <param name="Namespace">The generation a contract was signed for.</param>
        public Boolean CanRead(XSD_MsgDefNamespace Namespace)

            => !XSDMsgDefNamespace.HasValue ||
                XSDMsgDefNamespace.Value.IsSameGenerationAs(Namespace);

    }


    /// <summary>
    /// How a vehicle names a V2G root it trusts: by the name of its issuer and its serial number,
    /// which is what XMLDSig calls an X509IssuerSerial.
    /// </summary>
    /// <param name="IssuerName">The distinguished name of the root's issuer, which for a root is its own.</param>
    /// <param name="SerialNumber">The serial number, in decimal as XMLDSig writes it.</param>
    public sealed record V2GRootCertificateId(String  IssuerName,
                                              String  SerialNumber)
    {

        /// <summary>
        /// How a vehicle would name the given root.
        /// </summary>
        /// <param name="RootCertificate">A V2G root.</param>
        public static V2GRootCertificateId From(PnCCertificate RootCertificate)

            => new (RootCertificate.IssuerName,
                    RootCertificate.BouncyCastleCertificate.SerialNumber.ToString());

        /// <summary>
        /// Whether this names the given root.
        /// </summary>
        /// <param name="RootCertificate">A V2G root.</param>
        /// <remarks>
        /// The names are compared as names and not as texts. The same one is written in either
        /// direction, and with or without spaces, depending on who writes it.
        /// </remarks>
        public Boolean Names(PnCCertificate RootCertificate)
        {

            if (!String.Equals(SerialNumber.Trim().TrimStart('0'),
                               RootCertificate.BouncyCastleCertificate.SerialNumber.ToString(),
                               StringComparison.Ordinal))
            {
                return false;
            }

            try
            {
                return new X509Name(IssuerName).Equivalent(RootCertificate.BouncyCastleCertificate.IssuerDN);
            }
            catch
            {
                return false;
            }

        }

    }


    /// <summary>
    /// Where this library stops and ISO 15118 begins.
    ///
    /// OPCP transports three things it never looks inside: the request a vehicle makes when it
    /// plugs in, the response that goes back to it, and the signed contract data the contract
    /// provisioning service produces in between. All three are ISO 15118 structures, EXI- or
    /// XML-encoded and signed with XMLDSig, and nothing in the protocol this library implements
    /// needs to understand them - the pools move them, match them and store them by the metadata
    /// beside them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// So they stay behind this seam. <see cref="TestContractDataCodec"/> implements it with a
    /// container of this library's own, which is cryptographically real - the signatures are
    /// genuine ECDSA and are verified - and deliberately <b>not</b> the ISO 15118 wire format.
    /// It exists so that the whole Plug&amp;Charge lifecycle can be exercised end to end without
    /// an EXI codec.
    /// </para>
    /// <para>
    /// The real one is <c>ISO15118ContractDataCodec</c> in WWCP_OPCP_ISO15118, over the EXI codec and
    /// the XMLDSig support of <see href="https://github.com/OpenChargingCloud/WWCP_ISO15118">WWCP_ISO15118</see>.
    /// It is a project of its own because that codec is generated from the schemas of ISO 15118, which
    /// nobody may redistribute: this library builds without them, and that one does not.
    /// </para>
    /// </remarks>
    public interface IContractDataCodec
    {

        /// <summary>
        /// Read what a vehicle asked for, and verify that it was signed with the key of the
        /// provisioning certificate in it.
        /// </summary>
        /// <param name="Request">The certificate installation request, as it arrived.</param>
        /// <param name="Decoded">What the vehicle asked for.</param>
        /// <param name="ErrorResponse">Why it could not be read.</param>
        Boolean TryDecodeInstallationRequest(Byte[]                                                Request,
                                             [NotNullWhen(true)]  out CertificateInstallationRequest?  Decoded,
                                             [NotNullWhen(false)] out String?                      ErrorResponse);

        /// <summary>
        /// Sign contract data, as a contract provisioning service does.
        ///
        /// This is the one thing on this seam that produces an ISO 15118 structure rather than
        /// reading one, and it is the reason the contract certificate pool accepts anything at
        /// all: the pool takes contract data only from a signer it trusts, and a vehicle verifies
        /// that same signature before it installs the contract.
        /// </summary>
        /// <param name="ContractData">The contract certificate, its chain, and the wrapped key.</param>
        /// <param name="EMAId">The contract.</param>
        /// <param name="PCID">The vehicle it is for, when the operator named one.</param>
        /// <param name="SignerCertificate">The certificate the signature is made under.</param>
        /// <param name="SigningKey">The key to sign with.</param>
        /// <param name="SignerSubCAs">
        /// The intermediates between the signer and its V2G root. They travel with the signature,
        /// because whoever verifies it knows the root and nothing in between.
        /// </param>
        /// <param name="XSDMsgDefNamespace">The generation of ISO 15118 to sign for, when it is stated.</param>
        /// <exception cref="NotSupportedException">
        /// When ISO 15118 has no way to transport this: keys on a curve the given generation does not
        /// use, a chain that is too long, or fields that are not as long as they have to be.
        /// </exception>
        Byte[] SignContractData(ContractData                  ContractData,
                                EMA_Id                        EMAId,
                                PCID?                         PCID,
                                PnCCertificate                SignerCertificate,
                                AsymmetricKeyParameter        SigningKey,
                                IEnumerable<PnCCertificate>?  SignerSubCAs         = null,
                                XSD_MsgDefNamespace?          XSDMsgDefNamespace   = null);

        /// <summary>
        /// Verify the signature of signed contract data, and say who made it.
        ///
        /// That a signature is genuine says nothing about whether its maker is anybody: anyone can
        /// sign anything with a certificate of their own. The contract certificate pool validates
        /// the certificate returned here against the V2G roots before it stores a contract.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data.</param>
        /// <param name="SignerCertificate">The certificate the signature was verified under.</param>
        /// <param name="SignerSubCAs">The intermediates that came with it.</param>
        /// <param name="ErrorResponse">Why the signature is not acceptable.</param>
        Boolean TryReadSigner(Byte[]                                   SignedContractData,
                              [NotNullWhen(true)]  out PnCCertificate? SignerCertificate,
                              out IEnumerable<PnCCertificate>          SignerSubCAs,
                              [NotNullWhen(false)] out String?         ErrorResponse);

        /// <summary>
        /// Turn what the contract provisioning service signed into what goes back to the vehicle.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, as the pool stored it.</param>
        /// <param name="Response">The certificate installation response.</param>
        /// <param name="ErrorResponse">Why it could not be produced.</param>
        /// <param name="SessionId">The ISO 15118 session the response belongs to, when it is known.</param>
        Boolean TryEncodeInstallationResponse(Byte[]                            SignedContractData,
                                              [NotNullWhen(true)]  out Byte[]?  Response,
                                              [NotNullWhen(false)] out String?  ErrorResponse,
                                              Byte[]?                           SessionId   = null);

        /// <summary>
        /// A response saying that nothing could be installed.
        ///
        /// The contract certificate pool answers a vehicle that has no contract with one of these
        /// rather than with an error, because a charging station relaying the answer speaks
        /// ISO 15118 and not HTTP.
        /// </summary>
        /// <param name="Reason">Why nothing could be installed.</param>
        /// <param name="SessionId">The ISO 15118 session the response belongs to, when it is known.</param>
        /// <param name="XSDMsgDefNamespace">The generation of ISO 15118 the vehicle asked in, when it is known.</param>
        Byte[] EncodeNegativeResponse(String                Reason,
                                      Byte[]?               SessionId            = null,
                                      XSD_MsgDefNamespace?  XSDMsgDefNamespace   = null);

        /// <summary>
        /// Read the contract data out of what the contract provisioning service signed.
        ///
        /// The pool needs this to know what it is holding - which contract, whose certificate,
        /// valid until when - all of which it publishes when a manufacturer lists a vehicle's
        /// contracts, and none of which the request that stored it states separately.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data.</param>
        /// <param name="ContractData">What it contains.</param>
        /// <param name="ErrorResponse">Why it could not be read.</param>
        Boolean TryReadSignedContractData(Byte[]                                 SignedContractData,
                                          [NotNullWhen(true)]  out ContractData? ContractData,
                                          [NotNullWhen(false)] out String?       ErrorResponse);

        /// <summary>
        /// Which generation of ISO 15118 signed contract data is written in, or null when it does not
        /// say.
        ///
        /// A contract replaces only those of its own generation, so the pool has to be sure that the
        /// one it is told is the one it was given.
        /// </summary>
        /// <param name="SignedContractData">The signed contract data, which was read before.</param>
        XSD_MsgDefNamespace? GenerationOf(Byte[] SignedContractData)
            => null;

    }

}
