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

using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// A contract's private key, wrapped so that only one vehicle can unwrap it.
    /// </summary>
    /// <param name="EncryptedPrivateKey">The wrapped key: an initialisation vector followed by the ciphertext and, where the cipher has one, its tag.</param>
    /// <param name="DHPublicKey">The ephemeral public key the vehicle needs to unwrap it.</param>
    public sealed record WrappedContractKey(Byte[] EncryptedPrivateKey,
                                            Byte[] DHPublicKey);


    /// <summary>
    /// Wraps a contract's private key for one particular vehicle.
    ///
    /// A contract certificate is worth nothing without its private key, and the key has to reach
    /// the vehicle across a charging station that must not learn it. ISO 15118 solves this with an
    /// ephemeral key agreement: whoever issues the contract generates a throwaway key pair, agrees
    /// a secret with the public key in the vehicle's provisioning certificate, encrypts the
    /// contract's private key with it, and sends the throwaway public key along. Only the vehicle -
    /// the one holder of the provisioning private key - can arrive at the same secret.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The curve of the vehicle's key decides which of three transports is used, and the
    /// contract's key has to be on the same curve: ISO 15118 gives the wrapped key a fixed length,
    /// which leaves no room for a key of another size.
    /// </para>
    /// <list type="bullet">
    /// <item><description>
    /// <b>secp256r1</b>, ISO 15118-2: ECDH, ConcatKDF with SHA-256 and the other info
    /// <c>01 55 56</c>, AES-128-CBC without padding. 48 bytes, the initialisation vector first.
    /// These are the parameters both RISE-V2G and Josev use for [V2G2-818].
    /// </description></item>
    /// <item><description>
    /// <b>secp521r1</b>, ISO 15118-20: ECDH, ConcatKDF with SHA-512, AES-256-GCM. 94 bytes. The
    /// key derivation is the one of WWCP_ISO15118 and has not been checked against any other
    /// implementation, because none is known to have one.
    /// </description></item>
    /// <item><description>
    /// <b>ed448</b>: an Ed448 key can only sign, so its X448 counterpart (RFC 7748 §4.2) does the
    /// agreeing; the rest is as for secp521r1. <b>This one is this library's own.</b> An Ed448 key
    /// has 57 bytes, which makes 85 here, while the ISO 15118-20 schema has 84 for its X448 field.
    /// </description></item>
    /// </list>
    /// </remarks>
    public static class ContractKeyCrypto
    {

        #region Data

        /// <summary>
        /// The size of the initialisation vector in front of an AES-CBC ciphertext.
        /// </summary>
        public const Int32 CBC_IVLength   = 16;

        /// <summary>
        /// The size of the initialisation vector in front of an AES-GCM ciphertext.
        /// </summary>
        public const Int32 GCM_IVLength   = 12;

        /// <summary>
        /// The size of the tag behind an AES-GCM ciphertext.
        /// </summary>
        public const Int32 GCM_TagLength  = 16;

        /// <summary>
        /// What ISO 15118-2 mixes into the key derivation: the algorithm identification, and one
        /// letter each - U and V - for the two parties.
        /// </summary>
        private static readonly Byte[]      ISO15118_2_OtherInfo  = [ 0x01, 0x55, 0x56 ];

        /// <summary>
        /// The prime of the field both Ed448 and X448 are defined over: 2^448 - 2^224 - 1.
        /// </summary>
        private static readonly BigInteger  P448                  = BigInteger.Two.Pow(448).
                                                                        Subtract(BigInteger.Two.Pow(224)).
                                                                        Subtract(BigInteger.One);

        /// <summary>
        /// The constant d of the curve behind Ed448 (RFC 7748 §4.2).
        /// </summary>
        private static readonly BigInteger  D448                  = BigInteger.ValueOf(-39081);

        #endregion


        #region Wrap  (ContractPrivateKey, VehicleCertificate)

        /// <summary>
        /// Wrap a contract's private key so that only the given vehicle can unwrap it.
        /// </summary>
        /// <param name="ContractPrivateKey">The contract's private key.</param>
        /// <param name="VehicleCertificate">The vehicle's provisioning certificate.</param>
        /// <exception cref="NotSupportedException">When the two keys are not on the same curve, or on one ISO 15118 does not use.</exception>
        public static WrappedContractKey Wrap(AsymmetricKeyParameter  ContractPrivateKey,
                                              PnCCertificate          VehicleCertificate)
        {

            var vehiclePublicKey  = VehicleCertificate.BouncyCastleCertificate.GetPublicKey();
            var vehicleCurve      = CurveOf(vehiclePublicKey);
            var contractCurve     = CurveOf(ContractPrivateKey);

            if (contractCurve != vehicleCurve)
                throw new NotSupportedException($"A contract key on {contractCurve} cannot be wrapped for a vehicle on {vehicleCurve}!");

            var plaintext         = RawPrivateKey(ContractPrivateKey);

            if (vehicleCurve == SignatureAlgorithm.ed448)
            {

                var ephemeral     = new X448PrivateKeyParameters(new SecureRandom());

                return new WrappedContractKey(
                           EncryptGCM(plaintext, Agree(ephemeral, ToX448((Ed448PublicKeyParameters) vehiclePublicKey))),
                           ephemeral.GeneratePublicKey().GetEncoded()
                       );

            }

            // A throwaway key pair on the vehicle's own curve - the agreement only works if
            // both sides are on the same one.
            var ephemeralKeyPair  = PKIFactory.GenerateECCKeyPair(vehicleCurve.ToString());

            var secret            = Agree((ECPrivateKeyParameters) ephemeralKeyPair.Private,
                                          (ECPublicKeyParameters)  vehiclePublicKey);

            return new WrappedContractKey(
                       vehicleCurve == SignatureAlgorithm.secp256r1
                           ? EncryptCBC(plaintext, secret)
                           : EncryptGCM(plaintext, secret),
                       ((ECPublicKeyParameters) ephemeralKeyPair.Public).Q.GetEncoded(false)
                   );

        }

        #endregion

        #region Unwrap(WrappedKey, VehiclePrivateKey, ContractCertificate)

        /// <summary>
        /// Unwrap a contract's private key, as the vehicle does.
        /// </summary>
        /// <param name="WrappedKey">The wrapped key and the ephemeral public key that goes with it.</param>
        /// <param name="VehiclePrivateKey">The vehicle's provisioning private key.</param>
        /// <param name="ContractCertificate">The contract certificate the key arrived with.</param>
        /// <returns>The raw private key: a scalar as wide as its curve, or an Ed448 seed.</returns>
        /// <remarks>
        /// The certificate is here to be compared with. AES-CBC authenticates nothing: the wrong
        /// vehicle does not get an error from it but 32 bytes of nonsense, and only the public key
        /// in the certificate tells those from the contract's key.
        /// </remarks>
        /// <exception cref="CryptographicException">When what was unwrapped is not the key of the given contract.</exception>
        public static Byte[] Unwrap(WrappedContractKey      WrappedKey,
                                    AsymmetricKeyParameter  VehiclePrivateKey,
                                    PnCCertificate          ContractCertificate)
        {

            var curve = CurveOf(VehiclePrivateKey);

            Byte[] secret;

            try
            {

                secret = VehiclePrivateKey switch {

                             Ed448PrivateKeyParameters ed448
                                 => Agree(ToX448(ed448),
                                          new X448PublicKeyParameters(WrappedKey.DHPublicKey)),

                             ECPrivateKeyParameters    ecc
                                 => Agree(ecc,
                                          new ECPublicKeyParameters(
                                              ecc.Parameters.Curve.DecodePoint(WrappedKey.DHPublicKey),
                                              ecc.Parameters
                                          )),

                             _   => throw new NotSupportedException($"No contract key can be unwrapped with a key on {curve}!")

                         };

            }
            catch (Exception e) when (e is ArgumentException or FormatException or InvalidOperationException)
            {
                throw new CryptographicException("The ephemeral public key is not on the vehicle's curve!", e);
            }

            var plaintext = curve == SignatureAlgorithm.secp256r1
                                ? DecryptCBC(WrappedKey.EncryptedPrivateKey, secret, RawLengthOf(curve))
                                : DecryptGCM(WrappedKey.EncryptedPrivateKey, secret, RawLengthOf(curve));

            if (!BelongsTo(plaintext, ContractCertificate.BouncyCastleCertificate.GetPublicKey()))
                throw new CryptographicException($"What was unwrapped is not the private key of '{ContractCertificate.CommonName}'!");

            return plaintext;

        }

        #endregion


        #region (private, static) CurveOf        (Key)

        /// <summary>
        /// The curve a key is on, of the three OPCP names.
        /// </summary>
        private static SignatureAlgorithm CurveOf(AsymmetricKeyParameter Key)

            => Key switch {

                   Ed448PublicKeyParameters or
                   Ed448PrivateKeyParameters
                       => SignatureAlgorithm.ed448,

                   ECKeyParameters ecc when IsCurve(ecc, "secp256r1")
                       => SignatureAlgorithm.secp256r1,

                   ECKeyParameters ecc when IsCurve(ecc, "secp521r1")
                       => SignatureAlgorithm.secp521r1,

                   _   => throw new NotSupportedException("Contract keys are on secp256r1, secp521r1 or ed448!")

               };

        // Compared by the curve itself and not by its size: there are others with 256 bits.
        private static Boolean IsCurve(ECKeyParameters Key, String Name)
        {

            var curve = ECNamedCurveTable.GetByName(Name);

            return Key.Parameters.Curve.Equals(curve.Curve) &&
                   Key.Parameters.G.    Equals(curve.G);

        }

        #endregion

        #region (private, static) RawLengthOf    (Curve)

        /// <summary>
        /// How many bytes a raw private key on the given curve has.
        /// </summary>
        private static Int32 RawLengthOf(SignatureAlgorithm Curve)

            => Curve == SignatureAlgorithm.secp256r1
                   ? 32
                   : Curve == SignatureAlgorithm.secp521r1
                         ? 66
                         : Ed448PrivateKeyParameters.KeySize;

        #endregion

        #region (private, static) RawPrivateKey  (PrivateKey)

        /// <summary>
        /// The raw private key - what ISO 15118 transports, rather than a structured encoding of it.
        /// </summary>
        /// <remarks>
        /// Always as wide as the curve. One key in 256 begins with a zero byte, and leaving that
        /// out would make a wrapped key nobody could read.
        /// </remarks>
        private static Byte[] RawPrivateKey(AsymmetricKeyParameter PrivateKey)

            => PrivateKey switch {
                   Ed448PrivateKeyParameters ed448  => ed448.GetEncoded(),
                   ECPrivateKeyParameters    ecc    => BigIntegers.AsUnsignedByteArray(RawLengthOf(CurveOf(ecc)), ecc.D),
                   _                                => throw new ArgumentException("The contract's key is not a private key!",
                                                                                   nameof(PrivateKey))
               };

        #endregion

        #region (private, static) BelongsTo      (RawPrivateKey, PublicKey)

        /// <summary>
        /// Whether a raw private key is the other half of the given public key.
        /// </summary>
        private static Boolean BelongsTo(Byte[]                  RawPrivateKey,
                                         AsymmetricKeyParameter  PublicKey)
        {

            if (PublicKey is Ed448PublicKeyParameters ed448)
                return RawPrivateKey.Length == Ed448PrivateKeyParameters.KeySize &&
                       new Ed448PrivateKeyParameters(RawPrivateKey).GeneratePublicKey().GetEncoded().
                           AsSpan().SequenceEqual(ed448.GetEncoded());

            if (PublicKey is not ECPublicKeyParameters ecc)
                return false;

            var scalar = new BigInteger(1, RawPrivateKey);

            return scalar.SignValue > 0                    &&
                   scalar.CompareTo(ecc.Parameters.N) < 0  &&
                   ecc.Parameters.G.Multiply(scalar).Normalize().Equals(ecc.Q.Normalize());

        }

        #endregion


        #region (private, static) Agree          (PrivateKey, PublicKey)

        /// <summary>
        /// Agree a secret. Both sides reach the same one from opposite halves of the two key pairs.
        /// </summary>
        private static Byte[] Agree(ECPrivateKeyParameters  PrivateKey,
                                    ECPublicKeyParameters   PublicKey)
        {

            var agreement = new ECDHBasicAgreement();
            agreement.Init(PrivateKey);

            // As wide as the field, leading zeros included: that is what gets hashed.
            return BigIntegers.AsUnsignedByteArray(
                       agreement.GetFieldSize(),
                       agreement.CalculateAgreement(PublicKey)
                   );

        }

        private static Byte[] Agree(X448PrivateKeyParameters  PrivateKey,
                                    X448PublicKeyParameters   PublicKey)
        {

            var agreement = new X448Agreement();
            agreement.Init(PrivateKey);

            var secret    = new Byte[agreement.AgreementSize];
            agreement.CalculateAgreement(PublicKey, secret, 0);

            return secret;

        }

        #endregion

        #region (private, static) ToX448         (Key)

        /// <summary>
        /// The X448 key that agrees secrets on behalf of an Ed448 key.
        /// </summary>
        /// <remarks>
        /// RFC 8032 §5.2.5 derives the scalar an Ed448 key works with from its seed like this. The
        /// bits both RFCs then set and clear in it are the same ones, and X448 does it itself.
        /// </remarks>
        internal static X448PrivateKeyParameters ToX448(Ed448PrivateKeyParameters Key)
        {

            var seed    = Key.GetEncoded();
            var hash    = new Byte[2 * Ed448PrivateKeyParameters.KeySize];
            var shake   = new ShakeDigest(256);

            shake.BlockUpdate(seed, 0, seed.Length);
            shake.OutputFinal(hash, 0, hash.Length);

            return new X448PrivateKeyParameters(hash, 0);

        }

        /// <summary>
        /// The X448 public key that belongs to an Ed448 one.
        /// </summary>
        /// <remarks>
        /// RFC 7748 §4.2 maps one curve onto the other with u = y²/x². The encoding of an Ed448 key
        /// has only y in full, and the curve equation gives x² = (y² - 1) / (d·y² - 1).
        /// </remarks>
        internal static X448PublicKeyParameters ToX448(Ed448PublicKeyParameters Key)
        {

            var y        = new BigInteger(1, Key.GetEncoded(), 0, X448PublicKeyParameters.KeySize, bigEndian: false);
            var y2       = y.Multiply(y).Mod(P448);

            var above    = y2.Subtract(BigInteger.One).Mod(P448);

            // The neutral element and its like: no key anybody generated.
            if (above.SignValue == 0)
                throw new ArgumentException("The given Ed448 key is not usable for a key agreement!", nameof(Key));

            var u        = y2.Multiply(D448.Multiply(y2).Subtract(BigInteger.One)).
                              Multiply(above.ModInverse(P448)).
                              Mod(P448);

            var encoded  = BigIntegers.AsUnsignedByteArray(X448PublicKeyParameters.KeySize, u);
            Array.Reverse(encoded);

            return new X448PublicKeyParameters(encoded);

        }

        #endregion


        #region (private, static) EncryptCBC / DecryptCBC   [ISO 15118-2]

        private static Byte[] ISO15118_2_KeyOf(Byte[] Secret)

            => SHA256.HashData([ 0, 0, 0, 1, .. Secret, .. ISO15118_2_OtherInfo ])[..16];


        private static Byte[] EncryptCBC(Byte[]  Plaintext,
                                         Byte[]  Secret)
        {

            var iv         = RandomNumberGenerator.GetBytes(CBC_IVLength);

            using var aes  = Aes.Create();
            aes.Key        = ISO15118_2_KeyOf(Secret);

            // Two blocks exactly, so there is nothing to pad.
            return [.. iv, .. aes.EncryptCbc(Plaintext, iv, PaddingMode.None)];

        }

        private static Byte[] DecryptCBC(Byte[]  WrappedKey,
                                         Byte[]  Secret,
                                         Int32   Length)
        {

            RequireLength(WrappedKey, CBC_IVLength + Length);

            using var aes  = Aes.Create();
            aes.Key        = ISO15118_2_KeyOf(Secret);

            return aes.DecryptCbc(WrappedKey[CBC_IVLength..], WrappedKey[..CBC_IVLength], PaddingMode.None);

        }

        #endregion

        #region (private, static) EncryptGCM / DecryptGCM   [ISO 15118-20]

        private static Byte[] ISO15118_20_KeyOf(Byte[] Secret)

            => SHA512.HashData([ 0, 0, 0, 1, .. Secret ])[..32];


        private static Byte[] EncryptGCM(Byte[]  Plaintext,
                                         Byte[]  Secret)
        {

            var iv          = RandomNumberGenerator.GetBytes(GCM_IVLength);
            var ciphertext  = new Byte[Plaintext.Length];
            var tag         = new Byte[GCM_TagLength];

            using var gcm   = new AesGcm(ISO15118_20_KeyOf(Secret), GCM_TagLength);
            gcm.Encrypt(iv, Plaintext, ciphertext, tag);

            return [.. iv, .. ciphertext, .. tag];

        }

        private static Byte[] DecryptGCM(Byte[]  WrappedKey,
                                         Byte[]  Secret,
                                         Int32   Length)
        {

            RequireLength(WrappedKey, GCM_IVLength + Length + GCM_TagLength);

            var plaintext   = new Byte[Length];

            using var gcm   = new AesGcm(ISO15118_20_KeyOf(Secret), GCM_TagLength);

            gcm.Decrypt(WrappedKey.AsSpan(0, GCM_IVLength),
                        WrappedKey.AsSpan(GCM_IVLength, Length),
                        WrappedKey.AsSpan(GCM_IVLength + Length, GCM_TagLength),
                        plaintext);

            return plaintext;

        }

        #endregion

        #region (private, static) RequireLength  (WrappedKey, Length)

        private static void RequireLength(Byte[] WrappedKey, Int32 Length)
        {
            if (WrappedKey.Length != Length)
                throw new CryptographicException($"The wrapped key has {WrappedKey.Length} bytes, not {Length}!");
        }

        #endregion

    }

}
