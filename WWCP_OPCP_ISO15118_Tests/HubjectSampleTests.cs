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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.ISO15118_2.Generated;
using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

using Object = System.Object;

#endregion

namespace cloud.charging.open.protocols.opcp.ISO15118.Tests
{

    /// <summary>
    /// The messages in the examples of the specification, which Hubject's own service made. They are
    /// the only ones we have that nobody around here had a hand in.
    /// </summary>
    [TestFixture]
    public class HubjectSampleTests
    {

        #region Data

        private readonly ISO15118ContractDataCodec codec = new ();

        [OneTimeSetUp]
        public void NeedsTheSpecification()
            => SpecificationRepository.IgnoreWhenUnavailable();


        private const String SignedContractData  = "/v1/ccp/signedContractData";

        /// <summary>
        /// One example of the specification. The path to it is written out: an example that has moved
        /// has to be looked at.
        /// </summary>
        private static Byte[] Example(String Document, params Object[] Path)
        {

            JToken? token = SpecificationRepository.ReadDocument(Document);

            foreach (var step in Path)
                token = token?[step];

            return Convert.FromBase64String(token?.Value<String>()
                                                ?? throw new KeyNotFoundException($"'{Document}' has no example at '{Path.AggregateWith("/")}'!"));

        }

        private static Byte[] Request
            => Example("ccp.v1.json", "paths", SignedContractData, "post", "requestBody", "content", "application/json",
                       "examples", "example-1", "value", "certificateInstallationReq");

        private static Byte[] NothingFound
            => Example("ccp.v1.json", "paths", SignedContractData, "post", "responses", "404", "content", "application/json",
                       "examples", "No Contract available - ISO Complaint", "value", "CCPResponse", "emaidContent", 0,
                       "messageDef", "certificateInstallationRes");

        private static Byte[] Signed
            => Example("cps.v1.json", "components", "schemas", "SignedContractDataResponse", "x-examples", "example-1", "signedData");

        #endregion


        #region The_request_of_a_vehicle_is_read()

        /// <summary>
        /// Its signature included: it would not have been read otherwise.
        /// </summary>
        [Test]
        public void The_request_of_a_vehicle_is_read()
        {

            Assert.That(codec.TryDecodeInstallationRequest(Request, out var request, out var errorResponse),  Is.True, errorResponse);

            Assert.Multiple(() => {
                Assert.That(request!.PCID,                                        Is.EqualTo(PCID.Parse("hubjectopenpnc0001")));
                Assert.That(request.SessionId,                                    Is.EqualTo(Convert.FromHexString("69FC09895168C8B2")));
                Assert.That(request.XSDMsgDefNamespace,                           Is.EqualTo(XSD_MsgDefNamespace.ISO15118_2));
                Assert.That(request.RootCertificateIds.Single().SerialNumber,     Is.EqualTo("12345"));
                Assert.That(request.RootCertificateIds.Single().IssuerName,       Is.EqualTo("DC=V2G,C=DE,O=RISE V2G Project,CN=V2GRootCA"));
            });

        }

        #endregion

        #region Contract_data_signed_by_Hubject_is_accepted()

        [Test]
        public void Contract_data_signed_by_Hubject_is_accepted()
        {

            Assert.That(codec.TryReadSignedContractData(Signed, out var contractData, out var errorResponse),  Is.True, errorResponse);
            Assert.That(codec.TryReadSigner(Signed, out var signer, out var signerSubCAs, out errorResponse),   Is.True, errorResponse);

            Assert.Multiple(() => {
                Assert.That(contractData!.Contract,                                     Is.EqualTo(EMA_Id.Parse("EMP99CQATEST001")));
                Assert.That(contractData.SubCAs.Count(),                                Is.EqualTo(2));
                Assert.That(contractData.SubCAs.First().SubjectName,                    Is.EqualTo(contractData.ContractCertificate.IssuerName),
                            "The authority that issued the contract is the first one.");
                Assert.That(contractData.ContractSignatureEncryptedPrivateKey.Length,   Is.EqualTo(48));
                Assert.That(contractData.DHPublicKey.Length,                            Is.EqualTo(65));
                Assert.That(signerSubCAs.First().SubjectName,                           Is.EqualTo(signer!.IssuerName));
            });

        }

        #endregion

        #region Contract_data_signed_by_Hubject_reaches_the_vehicle_unchanged()

        /// <summary>
        /// The signature was made over elements in EXI, and what is stored is XML. That the vehicle
        /// can still verify it means that nothing got lost on the way.
        /// </summary>
        [Test]
        public void Contract_data_signed_by_Hubject_reaches_the_vehicle_unchanged()
        {

            Assert.That(codec.TryEncodeInstallationResponse(Signed, out var response, out var errorResponse, TestVehicle.SessionId),  Is.True, errorResponse);

            var message  = (V2G_Message) Iso2Codec.DecodeAny(response!, out var length);
            var verdict  = protocols.ISO15118.StateMachines.Iso2.Iso2ContractCheck.Evaluate(message.Body.BodyElement!, message.Header.Signature);

            Assert.Multiple(() => {
                Assert.That(length,                    Is.EqualTo(response!.Length));
                Assert.That(message.Header.SessionID,  Is.EqualTo(TestVehicle.SessionId));
                Assert.That(verdict.DigestOk,          Is.True);
                Assert.That(verdict.SignatureOk,       Is.True);
            });

        }

        #endregion

        #region Contract_data_somebody_changed_is_refused(Before, After)

        [TestCase("EMP99CQATEST001", "EMP99CQATEST002", TestName = "Contract_data_with_another_contract_is_refused")]
        [TestCase("#ID3",            "#ID1",            TestName = "Contract_data_with_a_part_nobody_signed_is_refused")]
        public void Contract_data_somebody_changed_is_refused(String Before, String After)
        {

            var text = Encoding.UTF8.GetString(Signed);
            Assert.That(text,  Does.Contain(Before));

            Assert.That(codec.TryReadSignedContractData(Encoding.UTF8.GetBytes(text.Replace(Before, After)), out _, out var errorResponse),  Is.False);
            Assert.That(errorResponse,  Is.Not.Null);

        }

        #endregion

        #region The_answer_that_there_is_no_contract_is_the_same_as_Hubject_s()

        /// <summary>
        /// Byte by byte. The reason in it is Hubject's too.
        /// </summary>
        [Test]
        public void The_answer_that_there_is_no_contract_is_the_same_as_Hubject_s()
        {

            Assert.That(codec.EncodeNegativeResponse("CPO certInstall status",
                                                     Convert.FromHexString("2A3DC6D75411F647"),
                                                     XSD_MsgDefNamespace.ISO15118_2),
                        Is.EqualTo(NothingFound));

        }

        #endregion

    }

}
