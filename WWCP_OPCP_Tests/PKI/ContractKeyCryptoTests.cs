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
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.PKI
{

    /// <summary>
    /// How a contract's private key gets into a car.
    ///
    /// Wrapping and unwrapping with the same code agree with each other whatever they do, so the
    /// first of these tests uses values that something else calculated.
    /// </summary>
    [TestFixture]
    public class ContractKeyCryptoTests
    {

        #region Data

        private PnCTestPKI pki = null!;

        [OneTimeSetUp]
        public void BuildInfrastructure()
            => pki = new PnCTestPKI();

        private static JObject VectorFor(String Curve)

            => (JObject) JObject.Parse(File.ReadAllText(Path.Combine(TestContext.CurrentContext.TestDirectory,
                                                                     "Vectors",
                                                                     "contract-key-wrapping.json")))["vectors"]!.
                             Single(vector => vector.Value<String>("curve") == Curve);

        /// <summary>
        /// A key pair made from its raw private key.
        /// </summary>
        private static AsymmetricCipherKeyPair KeyPairOf(String Curve, Byte[] RawPrivateKey)
        {

            if (Curve == "ed448")
            {
                var seed = new Ed448PrivateKeyParameters(RawPrivateKey);
                return new AsymmetricCipherKeyPair(seed.GeneratePublicKey(), seed);
            }

            var parameters  = ECNamedDomainParameters.LookupOid(ECNamedCurveTable.GetOid(Curve));
            var scalar      = new BigInteger(1, RawPrivateKey);

            return new AsymmetricCipherKeyPair(
                       new ECPublicKeyParameters (parameters.G.Multiply(scalar).Normalize(), parameters),
                       new ECPrivateKeyParameters(scalar, parameters)
                   );

        }

        private PnCCertificate Vehicle (AsymmetricCipherKeyPair KeyPair, String PCID = "WP0ZZZ12345678ABC9")
            => V2GLeafProfile.Provisioning.Issue(PCID,                KeyPair.Public, pki.OEMSubCA2,   TimeSpan.FromDays(1));

        private PnCCertificate Contract(AsymmetricCipherKeyPair KeyPair)
            => V2GLeafProfile.Contract.    Issue("DEECD123456789",    KeyPair.Public, pki.V2GMOSubCA2, TimeSpan.FromDays(1));

        #endregion


        #region What_somebody_else_wrapped_can_be_unwrapped(Curve)

        [TestCase("secp256r1")]
        [TestCase("secp521r1")]
        [TestCase("ed448")]
        public void What_somebody_else_wrapped_can_be_unwrapped(String Curve)
        {

            var vector     = VectorFor(Curve);

            Byte[] Of(String Name)
                => Convert.FromHexString(vector.Value<String>(Name)!);

            var vehicle    = KeyPairOf(Curve, Of("vehiclePrivateKey"));

            var unwrapped  = ContractKeyCrypto.Unwrap(
                                 new WrappedContractKey(Of("encryptedPrivateKey"), Of("dhPublicKey")),
                                 vehicle.Private,
                                 Vehicle(vehicle, vector.Value<String>("pcid") ?? "WP0ZZZ12345678ABC9"),
                                 Contract(KeyPairOf(Curve, Of("contractPrivateKey")))
                             );

            Assert.That(unwrapped,  Is.EqualTo(Of("contractPrivateKey")));

        }

        #endregion

        #region A_wrapped_key_is_as_long_as_ISO_15118_says(Curve, WrappedLength, DHLength)

        /// <summary>
        /// Contract keys that begin with a zero byte are in here on purpose: one in 256 does.
        /// </summary>
        [TestCase("secp256r1",  48,  65)]
        [TestCase("secp521r1",  94, 133)]
        [TestCase("ed448",      85,  56)]
        public void A_wrapped_key_is_as_long_as_ISO_15118_says(String Curve, Int32 WrappedLength, Int32 DHLength)
        {

            var raw       = Convert.FromHexString(VectorFor(Curve).Value<String>("contractPrivateKey")!);
            var contract  = KeyPairOf(Curve, raw);
            var vehicle   = NewKeyPair(Curve);

            var wrapped   = ContractKeyCrypto.Wrap(contract.Private, Contract(contract), Vehicle(vehicle));
            var again     = ContractKeyCrypto.Wrap(contract.Private, Contract(contract), Vehicle(vehicle));

            Assert.Multiple(() => {
                Assert.That(wrapped.EncryptedPrivateKey,  Has.Length.EqualTo(WrappedLength));
                Assert.That(wrapped.DHPublicKey,          Has.Length.EqualTo(DHLength));
                Assert.That(again.  DHPublicKey,          Is.Not.EqualTo(wrapped.DHPublicKey), "The ephemeral key is used once.");
                Assert.That(ContractKeyCrypto.Unwrap(wrapped, vehicle.Private, Vehicle(vehicle), Contract(contract)),  Is.EqualTo(raw));
            });

        }

        #endregion

        #region The_wrong_car_is_told_so_and_not_given_nonsense(Curve)

        [TestCase("secp256r1")]
        [TestCase("secp521r1")]
        [TestCase("ed448")]
        public void The_wrong_car_is_told_so_and_not_given_nonsense(String Curve)
        {

            var contract  = NewKeyPair(Curve);
            var another   = NewKeyPair(Curve);
            var wrapped   = ContractKeyCrypto.Wrap(contract.Private, Contract(contract), Vehicle(NewKeyPair(Curve)));

            Assert.That(() => ContractKeyCrypto.Unwrap(wrapped, another.Private, Vehicle(another), Contract(contract)),
                        Throws.InstanceOf<CryptographicException>());

        }

        #endregion

        #region A_tampered_or_truncated_key_is_noticed(Curve)

        [TestCase("secp256r1")]
        [TestCase("secp521r1")]
        [TestCase("ed448")]
        public void A_tampered_or_truncated_key_is_noticed(String Curve)
        {

            var vehicle    = NewKeyPair(Curve);
            var contract   = NewKeyPair(Curve);
            var wrapped    = ContractKeyCrypto.Wrap(contract.Private, Contract(contract), Vehicle(vehicle));

            var tampered   = wrapped.EncryptedPrivateKey.ToArray();
            tampered[20]  ^= 1;

            Assert.Multiple(() => {

                foreach (var broken in new[] {
                                           wrapped with { EncryptedPrivateKey = tampered },
                                           wrapped with { EncryptedPrivateKey = wrapped.EncryptedPrivateKey[..^1] },
                                           wrapped with { DHPublicKey         = wrapped.DHPublicKey[..^1] }
                                       })
                {
                    Assert.That(() => ContractKeyCrypto.Unwrap(broken, vehicle.Private, Vehicle(vehicle), Contract(contract)),
                                Throws.InstanceOf<CryptographicException>());
                }

            });

        }

        #endregion

        #region An_ISO_15118_20_key_is_tied_to_one_car_and_one_contract(Curve)

        /// <summary>
        /// Both are in the tag. The identifier was calculated elsewhere as well, since everything
        /// above would agree with itself on a wrong one.
        /// </summary>
        [TestCase("secp521r1")]
        [TestCase("ed448")]
        public void An_ISO_15118_20_key_is_tied_to_one_car_and_one_contract(String Curve)
        {

            var vector    = VectorFor(Curve);
            var contract  = KeyPairOf(Curve, Convert.FromHexString(vector.Value<String>("contractPrivateKey")!));
            var vehicle   = NewKeyPair(Curve);

            var wrapped   = ContractKeyCrypto.Wrap(contract.Private, Contract(contract), Vehicle(vehicle));

            Assert.Multiple(() => {

                foreach (var pcid in new[] { "WP0ZZZ12345678ABC9", "WP0-ZZZ-12345678ABC-9" })
                    Assert.That(Encoding.ASCII.GetString(ContractKeyCrypto.AdditionalData(Vehicle(vehicle, pcid), Contract(contract))),
                                Is.EqualTo(vector.Value<String>("pcid") + vector.Value<String>("contractSubjectKeyIdentifier")));

                Assert.That(() => ContractKeyCrypto.Unwrap(wrapped, vehicle.Private, Vehicle(vehicle, "WP0ZZZ12345678ABD8"), Contract(contract)),
                            Throws.InstanceOf<CryptographicException>(),
                            "The same key under another PCID.");

                Assert.That(() => ContractKeyCrypto.Unwrap(wrapped, vehicle.Private, Vehicle(vehicle), Contract(NewKeyPair(Curve))),
                            Throws.InstanceOf<CryptographicException>(),
                            "Next to another contract.");

            });

        }

        #endregion

        #region A_key_is_not_wrapped_for_a_certificate_it_does_not_belong_to()

        [Test]
        public void A_key_is_not_wrapped_for_a_certificate_it_does_not_belong_to()
        {
            Assert.That(() => ContractKeyCrypto.Wrap(NewKeyPair("secp256r1").Private,
                                                     Contract(NewKeyPair("secp256r1")),
                                                     Vehicle (NewKeyPair("secp256r1"))),
                        Throws.InstanceOf<ArgumentException>());
        }

        #endregion

        #region Keys_on_different_curves_are_not_mixed()

        [Test]
        public void Keys_on_different_curves_are_not_mixed()
        {
            Assert.Multiple(() => {

                var small = NewKeyPair("secp256r1");
                Assert.That(() => ContractKeyCrypto.Wrap(small.Private, Contract(small), Vehicle(NewKeyPair("secp521r1"))),
                            Throws.InstanceOf<NotSupportedException>());

                // As large as secp256r1, and still another curve.
                var other = NewKeyPair("secp256k1");
                Assert.That(() => ContractKeyCrypto.Wrap(other.Private, Contract(other), Vehicle(NewKeyPair("secp256k1"))),
                            Throws.InstanceOf<NotSupportedException>());

            });
        }

        #endregion

        #region An_Ed448_key_has_one_X448_counterpart_and_not_two()

        /// <summary>
        /// One way there starts at the private key and the other at the public one. They only meet
        /// if both are right.
        /// </summary>
        [Test]
        public void An_Ed448_key_has_one_X448_counterpart_and_not_two()
        {
            for (var i = 0; i < 50; i++)
            {

                var keyPair = PKIFactory.GenerateEd448KeyPair();

                Assert.That(ContractKeyCrypto.ToX448((Ed448PublicKeyParameters)  keyPair.Public).GetEncoded(),
                            Is.EqualTo(ContractKeyCrypto.ToX448((Ed448PrivateKeyParameters) keyPair.Private).GeneratePublicKey().GetEncoded()));

            }
        }

        #endregion


        #region (private, static) NewKeyPair(Curve)

        private static AsymmetricCipherKeyPair NewKeyPair(String Curve)

            => Curve == "ed448"
                   ? PKIFactory.GenerateEd448KeyPair()
                   : PKIFactory.GenerateECCKeyPair(Curve);

        #endregion

    }

}
