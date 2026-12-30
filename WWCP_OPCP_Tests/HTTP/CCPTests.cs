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
using System.Text;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.PKI;

using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.HTTP
{

    /// <summary>
    /// The Contract Certificate Pool: where a car that plugs in finds out what it charges under.
    /// </summary>
    [TestFixture]
    public class CCPTests : AOPCPEcosystemTests
    {

        #region Data

        private static readonly PCID    pcid    = PCID.  Parse("ECD12345671234567");
        private static readonly EMA_Id  emaId   = EMA_Id.Parse("DEECD123456789");
        private static readonly EMA_Id  emaId2  = EMA_Id.Parse("DEECD987654321");

        private IssuedCertificate vehicle = null!;

        [SetUp]
        public async Task IssueVehicle()
        {

            vehicle = pki.IssueProvisioningCertificate(pcid);

            // The pool takes contracts only from a signer under a V2G root it was given, and gives
            // them only to vehicles under the root of a manufacturer.
            await SeedRootCertificates();

            await PublishVehicle(vehicle);

        }

        private CCP_HTTPClient Signer()
            => new (baseURL, TokenFor(OPCPRole.CPS));

        private CCP_HTTPClient ChargePointOperator()
            => new (baseURL, TokenFor(OPCPRole.CPO));

        private CCP_HTTPClient Manufacturer()
            => new (baseURL, TokenFor([ OPCPRole.OEM ], [ pcid.WMI ]));

        private CCP_HTTPClient MobilityOperator()
            => new (baseURL, TokenFor([ OPCPRole.MO ], null, [ emaId.ProviderId ]));

        private Byte[] PlugIn(params EMA_Id[] Preferred)
            => TestContractDataCodec.EncodeInstallationRequest(vehicle, PrioritizedEMAIds: Preferred);

        #endregion


        #region A_car_that_plugs_in_gets_the_contract_that_was_waiting_for_it()

        /// <summary>
        /// The whole point of the protocol, in one test: a provisioning service files a contract,
        /// a car plugs in, and what comes back is that contract.
        /// </summary>
        [Test]
        public async Task A_car_that_plugs_in_gets_the_contract_that_was_waiting_for_it()
        {

            var contract  = NewContract(emaId, vehicle);
            var filed     = await Signer().AddSignedContractData(contract);

            Assert.That(filed.IsSuccess,  Is.True, filed.Error?.ToString());

            var installed = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.That(installed.IsSuccess,  Is.True, installed.Error?.ToString());

            Assert.Multiple(() => {
                Assert.That(installed.Data!.Installed,  Is.True);
                Assert.That(installed.Data.EMAId,       Is.EqualTo(emaId));
                Assert.That(installed.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(installed.Data.CpsV2GRootCertificateFingerprint,
                            Is.EqualTo(pki.V2GRoot.Certificate.SHA256Fingerprint));
            });

        }

        #endregion

        #region The_contract_the_car_receives_carries_a_key_only_that_car_can_unwrap()

        /// <summary>
        /// A contract certificate is worth nothing without its private key, and the key travels
        /// across a charging station that must not learn it. This follows it the whole way: the
        /// provisioning service wraps it against the vehicle's provisioning certificate, and the
        /// vehicle - and nobody else - unwraps it at the far end.
        /// </summary>
        [Test]
        public async Task The_contract_the_car_receives_carries_a_key_only_that_car_can_unwrap()
        {

            var contract   = NewContract(emaId, vehicle);
            await Signer().AddSignedContractData(contract);

            var installed  = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.That(installed.IsSuccess,  Is.True, installed.Error?.ToString());

            #region Unpack what came back, as the car would

            var response   = JObject.Parse(Encoding.UTF8.GetString(installed.Data!.CertificateInstallationRes));
            var signed     = Convert.FromBase64String(response.Value<String>("signedContractData")!);

            Assert.That(new TestContractDataCodec().TryReadSignedContractData(signed, out var contractData, out var why),
                        Is.True, why);

            #endregion

            var unwrapped  = ContractKeyCrypto.Unwrap(
                                 new WrappedContractKey(contractData!.ContractSignatureEncryptedPrivateKey,
                                                        contractData.DHPublicKey),
                                 vehicle.PrivateKey,
                                 vehicle.Certificate,
                                 contractData.ContractCertificate
                             );

            // Another car cannot: its provisioning key reaches a different shared secret.
            var otherCar   = pki.IssueProvisioningCertificate(PCID.Parse("ECD99999999999999"));

            Assert.Multiple(() => {

                Assert.That(contractData.Contract,             Is.EqualTo(emaId));
                Assert.That(unwrapped,                         Has.Length.EqualTo(32));
                Assert.That(contractData.ContractCertificate.CommonName,  Is.EqualTo(emaId.ToString()));

                Assert.That(() => ContractKeyCrypto.Unwrap(
                                      new WrappedContractKey(contractData.ContractSignatureEncryptedPrivateKey,
                                                             contractData.DHPublicKey),
                                      otherCar.PrivateKey,
                                      otherCar.Certificate,
                                      contractData.ContractCertificate),
                            Throws.InstanceOf<CryptographicException>(),
                            "Only the car the contract was wrapped for can unwrap it.");

            });

        }

        #endregion

        #region A_car_with_no_contract_gets_an_answer_it_can_still_pass_on()

        /// <summary>
        /// The polymorphic 404: the status says not-found, and the body is nevertheless a
        /// perfectly good ISO 15118 response - because the charging station relaying it speaks
        /// ISO 15118, not HTTP, and has to be handed something it can give the car.
        /// </summary>
        [Test]
        public async Task A_car_with_no_contract_gets_an_answer_it_can_still_pass_on()
        {

            var response = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.Multiple(() => {

                // Not an error as far as the client is concerned: there is a readable answer.
                Assert.That(response.IsSuccess,       Is.True, response.Error?.ToString());
                Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));

                Assert.That(response.Data!.Installed,  Is.False, "But nothing was installed.");
                Assert.That(response.Data.EMAId,       Is.Null);

                var iso = JObject.Parse(Encoding.UTF8.GetString(response.Data.CertificateInstallationRes));
                Assert.That(iso.Value<String>("responseCode"),  Is.EqualTo("FAILED"));
                Assert.That(iso.Value<String>("reason"),        Does.Contain("not found"));

            });

        }

        #endregion

        #region Asking_not_to_get_an_ISO_answer_gets_a_plain_refusal_instead()

        [Test]
        public async Task Asking_not_to_get_an_ISO_answer_gets_a_plain_refusal_instead()
        {

            var response = await ChargePointOperator().GetSignedContractData(PlugIn(),
                                                                             AlwaysReturnEXI: false);

            Assert.Multiple(() => {
                Assert.That(response.IsSuccess,            Is.False);
                Assert.That(response.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(response.Error!.FirstMessage,  Is.EqualTo("Contract or Vehicle not found."));
                Assert.That(response.TraceId,              Is.Not.Null);
            });

        }

        #endregion

        #region A_car_gets_the_contract_it_asked_for_and_otherwise_its_default()

        [Test]
        public async Task A_car_gets_the_contract_it_asked_for_and_otherwise_its_default()
        {

            var signer = Signer();

            await signer.AddSignedContractData(NewContract(emaId,  vehicle));
            await signer.AddSignedContractData(NewContract(emaId2, vehicle));

            var cpo        = ChargePointOperator();

            var preferred  = await cpo.GetSignedContractData(PlugIn(emaId2));
            var noOpinion  = await cpo.GetSignedContractData(PlugIn());

            Assert.Multiple(() => {
                Assert.That(preferred.Data!.EMAId,  Is.EqualTo(emaId2), "What the car asked for.");
                Assert.That(noOpinion.Data!.EMAId,  Is.EqualTo(emaId),  "The first one filed is the default.");
            });

        }

        #endregion

        #region A_manufacturer_can_change_which_contract_is_the_default()

        [Test]
        public async Task A_manufacturer_can_change_which_contract_is_the_default()
        {

            var signer = Signer();

            await signer.AddSignedContractData(NewContract(emaId,  vehicle));
            await signer.AddSignedContractData(NewContract(emaId2, vehicle));

            var changed  = await Manufacturer().SetDefaultContract(pcid, emaId2);
            var chosen   = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.Multiple(() => {
                Assert.That(changed.IsSuccess,   Is.True, changed.Error?.ToString());
                Assert.That(chosen.Data!.EMAId,  Is.EqualTo(emaId2));
            });

        }

        #endregion

        #region Deleting_the_default_leaves_the_car_without_one_and_says_so()

        /// <summary>
        /// The specification is deliberate here: no other contract is promoted, because choosing
        /// which contract a car charges under is not the pool's decision. The manufacturer is
        /// told instead.
        /// </summary>
        [Test]
        public async Task Deleting_the_default_leaves_the_car_without_one_and_says_so()
        {

            var signer     = Signer();
            var announced  = new List<(PCID, EMA_Id)>();

            Task OnLost(PCID pcid, EMA_Id emaId)
            {
                announced.Add((pcid, emaId));
                return Task.CompletedTask;
            }

            ccpAPI.OnDefaultContractLost += OnLost;

            try
            {

                await signer.AddSignedContractData(NewContract(emaId,  vehicle));
                await signer.AddSignedContractData(NewContract(emaId2, vehicle));

                var deleted   = await MobilityOperator().DeleteSignedContractData(emaId);
                var plugIn    = await ChargePointOperator().GetSignedContractData(PlugIn());
                var remaining = await Manufacturer().GetContracts(pcid);

                Assert.Multiple(() => {

                    Assert.That(deleted.IsSuccess,   Is.True, deleted.Error?.ToString());
                    Assert.That(announced,           Is.EqualTo(new[] { (pcid, emaId) }));

                    // The other contract is still there and is still not the default.
                    Assert.That(remaining.Data,      Has.Exactly(1).Items);
                    Assert.That(remaining.Data!.First().Value<Boolean>("defaultContract"),  Is.False);

                    Assert.That(plugIn.Data!.Installed,  Is.False, "So a car that expresses no preference gets nothing.");

                });

            }
            finally
            {
                ccpAPI.OnDefaultContractLost -= OnLost;
            }

        }

        #endregion


        #region A_contract_can_be_looked_up_and_listed()

        [Test]
        public async Task A_contract_can_be_looked_up_and_listed()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var looked  = await ChargePointOperator().LookupContract(emaId);
            var listed  = await Manufacturer().GetContracts(pcid);

            Assert.Multiple(() => {

                Assert.That(looked.IsSuccess,  Is.True, looked.Error?.ToString());
                Assert.That(looked.Data,       Has.Exactly(1).Items);

                var contract = looked.Data!.First();

                Assert.That(contract.Value<String> ("emaid"),            Is.EqualTo(emaId.ToString()));
                Assert.That(contract.Value<String> ("pcid"),             Is.EqualTo(pcid. ToString()));
                Assert.That(contract.Value<Boolean>("defaultContract"),  Is.True);

                // The pool read these out of what the provisioning service signed; nothing in
                // the request that stored it said them.
                Assert.That(contract.Value<String>("contractCertificate"),  Is.Not.Null.And.Not.Empty);
                Assert.That(contract.Value<String>("certValidFrom"),        Is.Not.Null);
                Assert.That(contract.Value<String>("certValidTo"),          Is.Not.Null);

                Assert.That(listed.Data,  Has.Exactly(1).Items);

            });

        }

        #endregion

        #region A_manufacturer_can_fetch_a_prepared_response_for_one_contract()

        [Test]
        public async Task A_manufacturer_can_fetch_a_prepared_response_for_one_contract()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var provided  = await Manufacturer().ProvideSignedContractData(emaId, pcid);
            var mismatch  = await Manufacturer().ProvideSignedContractData(emaId, PCID.Parse("ECD99999999999999"));

            Assert.Multiple(() => {
                Assert.That(provided.IsSuccess,               Is.True, provided.Error?.ToString());
                Assert.That(provided.Data!.CertificateInstallationRes,  Is.Not.Empty);
                Assert.That(mismatch.HTTPStatusCode,          Is.EqualTo(HTTPStatusCode.NotFound),
                            "A contract belongs to one vehicle, and asking for it under another finds nothing.");
            });

        }

        #endregion

        #region An_unsigned_contract_is_refused()

        /// <summary>
        /// The pool reads what it is handed, both to learn what it is holding and to check the
        /// signature. Storing something unverifiable would mean handing a car data it will refuse.
        /// </summary>
        [Test]
        public async Task An_unsigned_contract_is_refused()
        {

            var contract = NewContract(emaId, vehicle);

            var tampered = new SignedContractData(
                               contract.EMAId,
                               contract.PCID,
                               Encoding.UTF8.GetBytes("{\"payload\":\"\",\"signature\":\"\"}"),
                               contract.XSDMsgDefNamespace
                           );

            var response = await Signer().AddSignedContractData(tampered);

            Assert.Multiple(() => {
                Assert.That(response.IsSuccess,       Is.False);
                Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));
            });

        }

        #endregion

        #region Nonsense_in_place_of_a_request_is_refused()

        [Test]
        public async Task Nonsense_in_place_of_a_request_is_refused()
        {

            var response = await ChargePointOperator().GetSignedContractData("this is not a request"u8.ToArray());

            Assert.Multiple(() => {
                Assert.That(response.IsSuccess,            Is.False);
                Assert.That(response.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error!.FirstMessage,  Is.EqualTo("EXI format is invalid!"));
            });

        }

        #endregion


        #region Depublishing_a_vehicle_takes_its_contracts_with_it()

        /// <summary>
        /// The cascade from the provisioning certificate pool. A car whose provisioning
        /// certificate is gone can no longer prove it is the car these contracts were written
        /// for, so leaving them would leave them to fail at a charging station instead.
        /// </summary>
        [Test]
        public async Task Depublishing_a_vehicle_takes_its_contracts_with_it()
        {

            await SeedRootCertificates();

            var manufacturer = NewPCPClient([ OPCPRole.OEM ], [ WMI.Parse("ECD") ]);

            await manufacturer.AddOEMProvCert(
                      new ProvisioningCertificate(vehicle.Certificate,
                                                  pki.OEMSubCA1.Certificate,
                                                  pki.OEMSubCA2.Certificate));

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var before = await Manufacturer().GetContracts(pcid);

            await manufacturer.DeleteOEMProvCert(pcid);

            var after  = await Manufacturer().GetContracts(pcid);

            Assert.Multiple(() => {
                Assert.That(before.Data,  Has.Exactly(1).Items);
                Assert.That(after.Data,   Is.Empty, "The contracts went with the vehicle.");
            });

        }

        #endregion

        #region A_new_key_pair_takes_the_old_contracts_with_it()

        /// <summary>
        /// The workshop case. Every contract was wrapped against the old key, so none of them can
        /// be unwrapped by the car any more.
        /// </summary>
        [Test]
        public async Task A_new_key_pair_takes_the_old_contracts_with_it()
        {

            await SeedRootCertificates();

            var manufacturer = NewPCPClient([ OPCPRole.OEM ], [ WMI.Parse("ECD") ]);

            await manufacturer.AddOEMProvCert(
                      new ProvisioningCertificate(vehicle.Certificate,
                                                  pki.OEMSubCA1.Certificate,
                                                  pki.OEMSubCA2.Certificate));

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var before      = await Manufacturer().GetContracts(pcid);

            // The same car, a new key pair.
            var replacement = pki.IssueProvisioningCertificate(pcid);

            await manufacturer.AddOEMProvCert(
                      new ProvisioningCertificate(replacement.Certificate,
                                                  pki.OEMSubCA1.Certificate,
                                                  pki.OEMSubCA2.Certificate));

            var after       = await Manufacturer().GetContracts(pcid);

            Assert.Multiple(() => {
                Assert.That(before.Data,  Has.Exactly(1).Items);
                Assert.That(after.Data,   Is.Empty, "Nothing wrapped against the old key survives.");
            });

        }

        #endregion


        #region Only_a_charge_point_operator_may_answer_a_plugged_in_car(Role)

        [TestCase("OEM")]
        [TestCase("MO")]
        [TestCase("CPS")]
        public async Task Only_a_charge_point_operator_may_answer_a_plugged_in_car(String Role)
        {

            var client   = new CCP_HTTPClient(baseURL, TokenFor(OPCPRole.Parse(Role)));
            var response = await client.GetSignedContractData(PlugIn());

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));

        }

        #endregion

        #region Only_a_provisioning_service_may_file_contracts()

        [Test]
        public async Task Only_a_provisioning_service_may_file_contracts()
        {

            var contract = NewContract(emaId, vehicle);

            var byOperator = await MobilityOperator().  AddSignedContractData(contract);
            var byMaker    = await Manufacturer().      AddSignedContractData(contract);

            Assert.Multiple(() => {
                Assert.That(byOperator.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(byMaker.   HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
            });

        }

        #endregion

        #region An_operator_may_only_delete_its_own_contracts()

        [Test]
        public async Task An_operator_may_only_delete_its_own_contracts()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var stranger = new CCP_HTTPClient(baseURL,
                                              TokenFor([ OPCPRole.MO ], null, [ Provider_Id.Parse("DEXYZ") ]));

            var refused  = await stranger.       DeleteSignedContractData(emaId);
            var allowed  = await MobilityOperator().DeleteSignedContractData(emaId);

            Assert.Multiple(() => {
                Assert.That(refused.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(allowed.IsSuccess,       Is.True, allowed.Error?.ToString());
            });

        }

        #endregion

        #region An_unknown_contract_is_a_404()

        [Test]
        public async Task An_unknown_contract_is_a_404()
        {

            var looked  = await ChargePointOperator().LookupContract(EMA_Id.Parse("DEECD000000000"));
            var deleted = await MobilityOperator().   DeleteSignedContractData(EMA_Id.Parse("DEECD000000000"));

            Assert.Multiple(() => {
                Assert.That(looked.HTTPStatusCode,        Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(deleted.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(deleted.Error!.FirstMessage,  Does.Contain("not found"));
            });

        }

        #endregion

        #region A_manufacturer_has_no_say_over_somebody_elses_car()

        /// <summary>
        /// Being a manufacturer is a role; whose manufacturer is a scope. Listing a car's
        /// contracts, choosing between them and collecting one all ask for both.
        /// </summary>
        [Test]
        public async Task A_manufacturer_has_no_say_over_somebody_elses_car()
        {

            await Signer().AddSignedContractData(NewContract(emaId,  vehicle));
            await Signer().AddSignedContractData(NewContract(emaId2, vehicle));

            var stranger   = new CCP_HTTPClient(baseURL, TokenFor([ OPCPRole.OEM ], [ WMI.Parse("WVW") ]));

            var listed     = await stranger.GetContracts(pcid);
            var switched   = await stranger.SetDefaultContract(pcid, emaId2);
            var collected  = await stranger.ProvideSignedContractData(emaId, pcid);
            var looked     = await stranger.LookupContract(emaId);

            Assert.Multiple(async () => {

                Assert.That(listed.   HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(switched. HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(collected.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));

                Assert.That((await ccpAPI.Store.GetDefault(pcid)).SingleOrDefault()?.EMAId,  Is.EqualTo(emaId),
                            "The car still charges under what it charged under before.");

                // This request names no car, so a refusal would say that the contract exists.
                Assert.That(looked.   HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));

            });

        }

        #endregion

        #region A_contract_is_looked_up_by_those_it_concerns()

        [Test]
        public async Task A_contract_is_looked_up_by_those_it_concerns()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var stranger      = new CCP_HTTPClient(baseURL, TokenFor([ OPCPRole.MO ], null, [ Provider_Id.Parse("FRXYZ") ]));

            var byStranger    = await stranger.             LookupContract(emaId);
            var byOperator    = await MobilityOperator().   LookupContract(emaId);
            var byMaker       = await Manufacturer().       LookupContract(emaId);
            var byStation     = await ChargePointOperator().LookupContract(emaId);

            Assert.Multiple(() => {
                Assert.That(byStranger.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Forbidden));
                Assert.That(byOperator.IsSuccess,       Is.True, byOperator.Error?.ToString());
                Assert.That(byMaker.   IsSuccess,       Is.True, byMaker.   Error?.ToString());
                Assert.That(byStation. IsSuccess,       Is.True, byStation. Error?.ToString());
            });

        }

        #endregion

        #region A_contract_signed_by_nobody_in_particular_is_refused()

        /// <summary>
        /// The signature is genuine. Its maker just is not anybody: the certificate chains to a
        /// root this ecosystem never admitted, or comes without the chain that would say so.
        /// </summary>
        [Test]
        public async Task A_contract_signed_by_nobody_in_particular_is_refused()
        {

            var untrusted     = await Signer().AddSignedContractData(SignedBy(pki.IssueUntrusted("Somebody", Profile: V2GLeafProfile.ContractDataSigner), pcid));

            // Below a manufacturer's root, saying that one provisions contracts is not enough.
            var wrongDomain   = await Signer().AddSignedContractData(SignedBy(BelowTheManufacturer(), pcid));

            var withoutChain  = await Signer().AddSignedContractData(SignedBy(cpsSigner, pcid, WithChain: false));

            Assert.Multiple(async () => {

                foreach (var response in new[] { untrusted, wrongDomain, withoutChain })
                {
                    Assert.That(response.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.BadRequest));
                    Assert.That(response.Error?.FirstMessage,  Does.Contain("not trusted"));
                }

                Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty);

            });

        }

        #endregion

        #region A_pool_without_a_V2G_root_accepts_nothing()

        /// <summary>
        /// Not knowing whom to trust is a reason to trust nobody.
        /// </summary>
        [Test]
        public async Task A_pool_without_a_V2G_root_accepts_nothing()
        {

            foreach (var root in await rcpAPI.Store.GetAll(RootCertificateType.V2G))
                await rcpAPI.Store.Remove(root.Id!.Value);

            var response = await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));

        }

        #endregion

        #region A_second_car_cannot_take_over_a_contract()

        [Test]
        public async Task A_second_car_cannot_take_over_a_contract()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var taken   = await Signer().AddSignedContractData(SignedBy(cpsSigner, PCID.Parse("ECD99999999999999")));
            var renewed = await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            Assert.Multiple(async () => {
                Assert.That(taken.  HTTPStatusCode,                    Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(taken.  Error?.FirstMessage,               Does.Contain("already used by other PCID"));
                Assert.That(renewed.IsSuccess,                         Is.True, "Its own car may have it renewed.");
                Assert.That((await ccpAPI.Store.Get(emaId)).SingleOrDefault()?.PCID,     Is.EqualTo(pcid));
            });

        }

        #endregion

        #region Of_many_cars_claiming_one_contract_at_once_exactly_one_gets_it()

        /// <summary>
        /// The same rule under contention, where checking first and writing afterwards would let
        /// several of them through.
        /// </summary>
        [Test]
        public async Task Of_many_cars_claiming_one_contract_at_once_exactly_one_gets_it()
        {

            var store    = new InMemoryContractDataStore();
            var contract = NewContract(emaId, vehicle);

            var results  = await Task.WhenAll(
                               Enumerable.Range(0, 200).Select(i => Task.Run(() => store.Add(
                                   new SignedContractData(emaId,
                                                          PCID.Parse($"ECD{i:D14}"),
                                                          contract.SignedContractDataXML,
                                                          contract.XSDMsgDefNamespace)
                               )))
                           );

            Assert.That(results.Count(result => result is not null),  Is.EqualTo(1));

        }

        #endregion

        #region A_contract_filed_under_a_different_name_is_refused()

        /// <summary>
        /// What the request says it is has to be what was signed.
        /// </summary>
        [Test]
        public async Task A_contract_filed_under_a_different_name_is_refused()
        {

            var contract = NewContract(emaId, vehicle);

            var response = await Signer().AddSignedContractData(
                                     new SignedContractData(emaId2,
                                                            pcid,
                                                            contract.SignedContractDataXML,
                                                            contract.XSDMsgDefNamespace)
                                 );

            Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.BadRequest));

        }

        #endregion


        #region Only_a_provisioning_service_may_sign_a_contract()

        /// <summary>
        /// All of these are below the V2G root, and none of them is a provisioning service. Was the
        /// root all that counted, any charging station could write contracts.
        /// </summary>
        [Test]
        public async Task Only_a_provisioning_service_may_sign_a_contract()
        {

            var chargingStation  = await Signer().AddSignedContractData(SignedBy(pki.IssueSECCCertificate("DE*ICE*E45B*78C"), pcid));
            var anotherContract  = await Signer().AddSignedContractData(SignedBy(pki.IssueContractCertificate(emaId2),        pcid));

            Assert.Multiple(async () => {

                foreach (var response in new[] { chargingStation, anotherContract })
                {
                    Assert.That(response.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.BadRequest));
                    Assert.That(response.Error?.FirstMessage,  Does.Contain("not a certificate provisioning service"));
                }

                Assert.That(await ccpAPI.Store.Get(emaId),  Is.Empty);

            });

        }

        #endregion


        #region A_car_only_gets_contracts_it_is_able_to_verify()

        /// <summary>
        /// A car names the V2G roots it trusts. A contract signed below another one is one it
        /// would refuse.
        /// </summary>
        [Test]
        public async Task A_car_only_gets_contracts_it_is_able_to_verify()
        {

            var elsewhere  = new PnCTestPKI(Name: "Elsewhere").V2GRoot.Certificate;

            await rcpAPI.Store.Add(new RootCertificate(RootCertificateType.V2G, elsewhere));
            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var cpo        = ChargePointOperator();

            Task<OPCPResponse<InstalledContract>> Trusting(params V2GRootCertificateId[] Roots)
                => cpo.GetSignedContractData(TestContractDataCodec.EncodeInstallationRequest(vehicle, Roots));

            var here       = V2GRootCertificateId.From(pki.V2GRoot.Certificate);
            var there      = V2GRootCertificateId.From(elsewhere);

            var both       = await Trusting(there, here);
            var one        = await Trusting(here);
            var other      = await Trusting(there);
            var unheardOf  = await Trusting(new V2GRootCertificateId("CN=Nobody", "1"));
            var silent     = await Trusting();

            Assert.Multiple(() => {
                Assert.That(both.     Data!.Installed,  Is.True);
                Assert.That(one.      Data!.Installed,  Is.True);
                Assert.That(other.    Data!.Installed,  Is.False, "It has never heard of the root this contract is signed under.");
                Assert.That(unheardOf.Data!.Installed,  Is.False);
                Assert.That(silent.   Data!.Installed,  Is.True,  "Nothing named is nothing to go by.");
            });

        }

        #endregion

        #region A_contract_signed_under_two_roots_serves_the_cars_of_both()

        /// <summary>
        /// The same contract, signed under two V2G roots. Every car gets the signature it can
        /// verify, whichever of them was filed last.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task A_contract_signed_under_two_roots_serves_the_cars_of_both(Boolean HereFirst)
        {

            var elsewhere  = await AnotherV2GRoot();
            var here       = NewContract(emaId, vehicle);
            var there      = AlsoSignedBy(elsewhere.IssueCPSSigningCertificate(), here);

            foreach (var contract in HereFirst ? new[] { here, there } : [ there, here ])
            {
                var filed = await Signer().AddSignedContractData(contract);
                Assert.That(filed.IsSuccess,  Is.True, filed.Error?.ToString());
            }

            var hereRoot   = pki.      V2GRoot.Certificate;
            var thereRoot  = elsewhere.V2GRoot.Certificate;

            var (hereSigner,  hereContract)   = await WhatACarGets(hereRoot);
            var (thereSigner, thereContract)  = await WhatACarGets(thereRoot);
            var (bothSigner,  _)              = await WhatACarGets(hereRoot, thereRoot);

            Assert.Multiple(async () => {

                Assert.That(hereSigner,      Is.EqualTo(hereRoot. SHA256Fingerprint));
                Assert.That(thereSigner,     Is.EqualTo(thereRoot.SHA256Fingerprint));
                Assert.That(bothSigner,      Is.EqualTo((HereFirst ? thereRoot : hereRoot).SHA256Fingerprint), "The one filed last.");

                Assert.That(thereContract,   Is.EqualTo(hereContract),  "It is one contract.");
                Assert.That(await ccpAPI.Store.GetByVehicle(pcid),  Has.Exactly(1).Items);

            });

        }

        #endregion

        #region A_renewed_contract_leaves_nothing_of_the_one_before()

        /// <summary>
        /// Another certificate is another contract key. A car that could only verify the old
        /// signature gets nothing until the new contract is signed for it as well, rather than a
        /// contract that has been replaced.
        /// </summary>
        [Test]
        public async Task A_renewed_contract_leaves_nothing_of_the_one_before()
        {

            var elsewhere  = await AnotherV2GRoot();
            var signer     = elsewhere.IssueCPSSigningCertificate();
            var old        = NewContract(emaId, vehicle);
            var renewed    = NewContract(emaId, vehicle);

            await Signer().AddSignedContractData(old);
            await Signer().AddSignedContractData(AlsoSignedBy(signer, old));
            await Signer().AddSignedContractData(renewed);

            var (nobody, _)          = await WhatACarGets(elsewhere.V2GRoot.Certificate);

            await Signer().AddSignedContractData(AlsoSignedBy(signer, renewed));

            var (somebody, contract) = await WhatACarGets(elsewhere.V2GRoot.Certificate);

            Assert.Multiple(() => {
                Assert.That(nobody,    Is.Null);
                Assert.That(somebody,  Is.EqualTo(elsewhere.V2GRoot.Certificate.SHA256Fingerprint));
                Assert.That(contract,  Is.EqualTo(renewed.ContractCertificate!.SHA256Fingerprint));
            });

        }

        #endregion

        #region Signing_again_under_the_same_root_replaces_only_that_signature()

        [Test]
        public async Task Signing_again_under_the_same_root_replaces_only_that_signature()
        {

            var elsewhere  = await AnotherV2GRoot();
            var contract   = NewContract(emaId, vehicle);

            await Signer().AddSignedContractData(contract);
            await Signer().AddSignedContractData(AlsoSignedBy(elsewhere.IssueCPSSigningCertificate(), contract));

            var again      = AlsoSignedBy(pki.IssueCPSSigningCertificate("The next signer"), contract);
            await Signer().AddSignedContractData(again);

            var held       = (await ccpAPI.Store.Get(emaId)).SingleOrDefault();

            Assert.Multiple(() => {
                Assert.That(held!.Signatures,                        Has.Exactly(2).Items);
                Assert.That(held. Signatures[0].SignedContractDataXML,  Is.EqualTo(again.SignedContractDataXML));
                Assert.That(held. Signatures[1].IsUnder(elsewhere.V2GRoot.Certificate.SHA256Fingerprint),  Is.True);
                Assert.That(held. IsDefault,                         Is.True);
            });

        }

        #endregion

        #region Signatures_filed_at_once_are_all_kept()

        [Test]
        public async Task Signatures_filed_at_once_are_all_kept()
        {

            var contract  = NewContract(emaId, vehicle);
            var roots     = Enumerable.Range(0, 32).Select(number => $"{number:X64}").ToArray();
            var store     = new InMemoryContractDataStore();

            await Task.WhenAll(roots.Select(root => Task.Run(() => store.Add(contract.With(CpsV2GRootCertificateFingerprint: root)))));

            Assert.That((await store.Get(emaId)).Single().Signatures.Select(signature => signature.CpsV2GRootCertificateFingerprint),
                        Is.EquivalentTo(roots));

        }

        #endregion

        #region A_contract_is_listed_once_for_each_root_it_is_signed_under()

        /// <summary>
        /// An entry has room for one V2G root, and whoever asks may name the one of interest.
        /// </summary>
        [Test]
        public async Task A_contract_is_listed_once_for_each_root_it_is_signed_under()
        {

            var elsewhere  = await AnotherV2GRoot();
            var contract   = NewContract(emaId, vehicle);
            var here       = pki.      V2GRoot.Certificate.SHA256Fingerprint;
            var there      = elsewhere.V2GRoot.Certificate.SHA256Fingerprint;

            await Signer().AddSignedContractData(contract);
            await Signer().AddSignedContractData(AlsoSignedBy(elsewhere.IssueCPSSigningCertificate(), contract));

            static IEnumerable<String?> RootsOf(OPCPResponse<IEnumerable<JObject>> Response)
                => Response.Data!.Select(entry => entry.Value<String>("cpsV2GRootCertificateFingerprint"));

            var operators  = MobilityOperator();
            var maker      = Manufacturer();

            var looked     = await operators.LookupContract(emaId);
            var lookedOne  = await operators.LookupContract(emaId, CpsV2GRootCertificateFingerprint: here.ToLowerInvariant());
            var lookedNone = await operators.LookupContract(emaId, CpsV2GRootCertificateFingerprint: pki.OEMRoot.Certificate.SHA256Fingerprint);
            var lookedIso  = await operators.LookupContract(emaId, XSDMsgDefNamespace: XSD_MsgDefNamespace.ISO15118_20);

            var listed     = await maker.GetContracts(pcid);
            var listedIso  = await maker.GetContracts(pcid, XSD_MsgDefNamespace.ISO15118_20);

            var collected  = await maker.ProvideSignedContractData(emaId, pcid, CpsV2GRootCertificateFingerprint: here);
            var other      = await maker.ProvideSignedContractData(emaId, pcid, CpsV2GRootCertificateFingerprint: there);

            Assert.Multiple(() => {

                Assert.That(RootsOf(looked),            Is.EqualTo(new[] { there, here }));
                Assert.That(RootsOf(lookedOne),         Is.EqualTo(new[] { here }));
                Assert.That(lookedNone.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(lookedIso. HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));

                Assert.That(RootsOf(listed),            Is.EqualTo(new[] { there, here }));
                Assert.That(listed.Data!.Select(entry => entry.Value<Boolean>("defaultContract")),  Is.All.True);
                Assert.That(listedIso.IsSuccess,        Is.True);
                Assert.That(listedIso.Data,             Is.Empty);

                Assert.That(collected.Data!.CpsV2GRootCertificateFingerprint,  Is.EqualTo(here));
                Assert.That(other.    Data!.CpsV2GRootCertificateFingerprint,  Is.EqualTo(there));

            });

        }

        #endregion

        #region Deleting_a_contract_deletes_all_of_its_signatures()

        [Test]
        public async Task Deleting_a_contract_deletes_all_of_its_signatures()
        {

            var elsewhere  = await AnotherV2GRoot();
            var contract   = NewContract(emaId, vehicle);
            var removed    = 0;

            await Signer().AddSignedContractData(contract);
            await Signer().AddSignedContractData(AlsoSignedBy(elsewhere.IssueCPSSigningCertificate(), contract));

            Task OnRemoved(SignedContractData Gone)
            {
                removed++;
                return Task.CompletedTask;
            }

            ccpAPI.OnContractRemoved += OnRemoved;

            try
            {

                var deleted      = await MobilityOperator().DeleteSignedContractData(emaId);
                var (here,  _)   = await WhatACarGets(pki.      V2GRoot.Certificate);
                var (there, _)   = await WhatACarGets(elsewhere.V2GRoot.Certificate);

                Assert.Multiple(() => {
                    Assert.That(deleted.IsSuccess,  Is.True, deleted.Error?.ToString());
                    Assert.That(removed,            Is.EqualTo(1), "One contract, however often it was signed.");
                    Assert.That(here,               Is.Null);
                    Assert.That(there,              Is.Null);
                });

            }
            finally
            {
                ccpAPI.OnContractRemoved -= OnRemoved;
            }

        }

        #endregion

        #region Contracts_for_both_generations_are_kept_side_by_side(...)

        /// <summary>
        /// They need certificates on different curves, so a car that speaks both needs two of them.
        /// </summary>
        [Test]
        public async Task Contracts_for_both_generations_are_kept_side_by_side([Values] Boolean ISO15118_2First)
        {

            var iso2        = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var iso20       = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);
            var replaced    = new List<Boolean>();

            Task OnStored(SignedContractData Contract, Boolean Replaced)
            {
                replaced.Add(Replaced);
                return Task.CompletedTask;
            }

            ccpAPI.OnContractStored += OnStored;

            try
            {
                await Signer().AddSignedContractData(ISO15118_2First ? iso2  : iso20);
                await Signer().AddSignedContractData(ISO15118_2First ? iso20 : iso2);
            }
            finally
            {
                ccpAPI.OnContractStored -= OnStored;
            }

            static IEnumerable<String?> GenerationsOf(OPCPResponse<IEnumerable<JObject>> Response)
                => Response.Data!.Select(entry => entry.Value<String>("xsdMsgDefNamespace"));

            var both        = new[] { XSD_MsgDefNamespace.ISO15118_2.ToString(), XSD_MsgDefNamespace.ISO15118_20.ToString() };

            var looked      = await MobilityOperator().LookupContract(emaId);
            var looked20    = await MobilityOperator().LookupContract(emaId, XSDMsgDefNamespace: XSD_MsgDefNamespace.ISO15118_20);
            var listed      = await Manufacturer().GetContracts(pcid);
            var listed2     = await Manufacturer().GetContracts(pcid, XSD_MsgDefNamespace.ISO15118_2);

            Assert.Multiple(() => {

                Assert.That(replaced,                  Is.EqualTo(new[] { false, false }), "Neither is a renewal of the other.");

                Assert.That(GenerationsOf(looked),     Is.EqualTo(both));
                Assert.That(GenerationsOf(looked20),   Is.EqualTo(both[1..]));
                Assert.That(GenerationsOf(listed),     Is.EqualTo(both));
                Assert.That(GenerationsOf(listed2),    Is.EqualTo(both[..1]));

                Assert.That(listed.Data!.Select(entry => entry.Value<Boolean>("defaultContract")),  Is.All.True,
                            "The default is an EMAID, and it is the first one of this car.");

            });

        }

        #endregion

        #region A_renewal_only_replaces_the_contract_of_its_own_generation()

        [Test]
        public async Task A_renewal_only_replaces_the_contract_of_its_own_generation()
        {

            var store    = new InMemoryContractDataStore();
            var iso2     = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var iso20    = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);

            // The other name of the same generation.
            var renewed  = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20_2020);

            await store.Add(iso2);
            await store.Add(iso20);

            var stored   = await store.Add(renewed);

            Assert.Multiple(async () => {
                Assert.That(stored?.Replaced,  Is.True);
                Assert.That((await store.Get(emaId)).Select(contract => contract.ContractCertificate),
                            Is.EqualTo(new[] { iso2.ContractCertificate, renewed.ContractCertificate }));
                Assert.That(store.Count,       Is.EqualTo(2));
            });

        }

        #endregion

        #region A_contract_that_serves_both_generations_takes_the_place_of_both()

        /// <summary>
        /// No certificate of ISO 15118 does, but nothing in OPCP forbids it. There must never be two
        /// contracts to choose from.
        /// </summary>
        [Test]
        public async Task A_contract_that_serves_both_generations_takes_the_place_of_both()
        {

            var store    = new InMemoryContractDataStore();
            var contract = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var other    = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);

            await store.Add(contract);
            await store.Add(other);
            await store.Add(new SignedContractData(emaId,
                                                   pcid,
                                                   contract.SignedContractDataXML,
                                                   XSD_MsgDefNamespace.ISO15118_20,
                                                   CpsV2GRootCertificateFingerprint:  contract.CpsV2GRootCertificateFingerprint,
                                                   ContractCertificate:               contract.ContractCertificate));

            var held     = await store.Get(emaId);

            Assert.Multiple(() => {
                Assert.That(held,                             Has.Exactly(1).Items);
                Assert.That(held[0].ContractCertificate,      Is.EqualTo(contract.ContractCertificate));
                Assert.That(held[0].Signatures,               Has.Exactly(2).Items);
            });

        }

        #endregion

        #region A_second_car_cannot_have_the_contract_for_the_other_generation()

        [Test]
        public async Task A_second_car_cannot_have_the_contract_for_the_other_generation()
        {

            var otherCar  = pki.IssueProvisioningCertificate(PCID.Parse("ECD99999999999999"));

            await Signer().AddSignedContractData(NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2));

            var refused   = await Signer().AddSignedContractData(NewContract(emaId, otherCar, For: XSD_MsgDefNamespace.ISO15118_20));

            Assert.Multiple(async () => {
                Assert.That(refused.HTTPStatusCode,               Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(await ccpAPI.Store.Get(emaId),        Has.Exactly(1).Items);
            });

        }

        #endregion

        #region Another_default_is_one_for_both_generations()

        [Test]
        public async Task Another_default_is_one_for_both_generations()
        {

            await Signer().AddSignedContractData(NewContract(emaId,  vehicle, For: XSD_MsgDefNamespace.ISO15118_2));
            await Signer().AddSignedContractData(NewContract(emaId,  vehicle, For: XSD_MsgDefNamespace.ISO15118_20));
            await Signer().AddSignedContractData(NewContract(emaId2, vehicle, For: XSD_MsgDefNamespace.ISO15118_2));
            await Signer().AddSignedContractData(NewContract(emaId2, vehicle, For: XSD_MsgDefNamespace.ISO15118_20));

            var before   = await ccpAPI.Store.GetDefault(pcid);
            var changed  = await Manufacturer().SetDefaultContract(pcid, emaId2);
            var after    = await ccpAPI.Store.GetDefault(pcid);

            Assert.Multiple(async () => {
                Assert.That(changed.IsSuccess,                                              Is.True, changed.Error?.ToString());
                Assert.That(before.Select(contract => contract.EMAId),                      Is.EqualTo(new[] { emaId,  emaId  }));
                Assert.That(after. Select(contract => contract.EMAId),                      Is.EqualTo(new[] { emaId2, emaId2 }));
                Assert.That((await ccpAPI.Store.Get(emaId)).Select(contract => contract.IsDefault),  Is.All.False);
            });

        }

        #endregion

        #region A_manufacturer_that_names_no_generation_gets_ISO_15118_2_first()

        /// <summary>
        /// That is the default in the specification. A contract for ISO 15118-20 is still better than
        /// none.
        /// </summary>
        [Test]
        public async Task A_manufacturer_that_names_no_generation_gets_ISO_15118_2_first()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20));
            var only      = await Manufacturer().ProvideSignedContractData(emaId, pcid);

            await Signer().AddSignedContractData(NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2));
            await Signer().AddSignedContractData(NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20));

            var unnamed   = await Manufacturer().ProvideSignedContractData(emaId, pcid);
            var named     = await Manufacturer().ProvideSignedContractData(emaId, pcid, XSDMsgDefNamespace: XSD_MsgDefNamespace.ISO15118_20_2020);

            Assert.Multiple(() => {
                Assert.That(only.   Data?.XSDMsgDefNamespace,  Is.EqualTo(XSD_MsgDefNamespace.ISO15118_20));
                Assert.That(unnamed.Data?.XSDMsgDefNamespace,  Is.EqualTo(XSD_MsgDefNamespace.ISO15118_2));
                Assert.That(named.  Data?.XSDMsgDefNamespace,  Is.EqualTo(XSD_MsgDefNamespace.ISO15118_20), "It has two names.");
            });

        }

        #endregion

        #region Deleting_an_EMAID_deletes_and_revokes_the_contracts_for_both_generations()

        /// <summary>
        /// The request names the EMAID and nothing else. The car loses its default once, not twice.
        /// </summary>
        [Test]
        public async Task Deleting_an_EMAID_deletes_and_revokes_the_contracts_for_both_generations()
        {

            var iso2     = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var iso20    = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);
            var removed  = new List<XSD_MsgDefNamespace>();
            var lost     = 0;

            Task OnRemoved(SignedContractData Contract)
            {
                removed.Add(Contract.XSDMsgDefNamespace);
                return Task.CompletedTask;
            }

            Task OnLost(PCID PCID, EMA_Id EMAId)
            {
                lost++;
                return Task.CompletedTask;
            }

            await Signer().AddSignedContractData(iso2);
            await Signer().AddSignedContractData(iso20);

            ccpAPI.OnContractRemoved      += OnRemoved;
            ccpAPI.OnDefaultContractLost  += OnLost;

            try
            {

                var deleted = await MobilityOperator().DeleteSignedContractData(emaId);

                Assert.Multiple(async () => {
                    Assert.That(deleted.IsSuccess,                                    Is.True, deleted.Error?.ToString());
                    Assert.That(await ccpAPI.Store.Get(emaId),                        Is.Empty);
                    Assert.That(moResponder.IsRevoked(iso2. ContractCertificate!),    Is.True);
                    Assert.That(moResponder.IsRevoked(iso20.ContractCertificate!),    Is.True);
                    Assert.That(removed,                                              Is.EqualTo(new[] { XSD_MsgDefNamespace.ISO15118_2, XSD_MsgDefNamespace.ISO15118_20 }));
                    Assert.That(lost,                                                 Is.EqualTo(1));
                });

            }
            finally
            {
                ccpAPI.OnContractRemoved      -= OnRemoved;
                ccpAPI.OnDefaultContractLost  -= OnLost;
            }

        }

        #endregion

        #region A_contract_that_cannot_be_revoked_does_not_keep_the_other_one()

        [Test]
        public async Task A_contract_that_cannot_be_revoked_does_not_keep_the_other_one()
        {

            await using var server  = new DisposableServer(await HTTPServer.StartNew());

            var iso2      = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var iso20     = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);

            var pool      = new CCP_HTTPAPI(server.HTTPServer,
                                            rcpAPI.Store,
                                            AccessTokenValidator:       tokenIssuer,
                                            RevokeContractCertificate:  (certificate, _, _) => certificate == iso2.ContractCertificate
                                                                                                    ? throw new InvalidOperationException("The HSM is on fire.")
                                                                                                    : Task.FromResult(new ContractRevocationResult(ContractRevocationStatus.Revoked)));

            await pool.Store.Add(iso2);
            await pool.Store.Add(iso20);

            var deleted   = await new CCP_HTTPClient(URL.Parse($"http://127.0.0.1:{server.HTTPServer.TCPPort}"),
                                                     TokenFor([ OPCPRole.MO ], null, [ emaId.ProviderId ])).
                                      DeleteSignedContractData(emaId);

            Assert.Multiple(async () => {
                Assert.That(deleted.HTTPStatusCode,        Is.EqualTo(HTTPStatusCode.InternalServerError));
                Assert.That(deleted.Error?.ToString(),     Does.Contain($"{XSD_MsgDefNamespace.ISO15118_2}: The HSM is on fire."));
                Assert.That((await pool.Store.Get(emaId)).Select(contract => contract.ContractCertificate),
                            Is.EqualTo(new[] { iso2.ContractCertificate }));
            });

        }

        #endregion

        #region A_default_is_not_lost_while_there_is_a_contract_for_the_other_generation()

        [Test]
        public async Task A_default_is_not_lost_while_there_is_a_contract_for_the_other_generation()
        {

            var iso2     = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_2);
            var iso20    = NewContract(emaId, vehicle, For: XSD_MsgDefNamespace.ISO15118_20);
            var lost     = new List<EMA_Id>();

            Task OnLost(PCID PCID, EMA_Id EMAId)
            {
                lost.Add(EMAId);
                return Task.CompletedTask;
            }

            await Signer().AddSignedContractData(iso2);
            await Signer().AddSignedContractData(iso20);

            ccpAPI.OnDefaultContractLost += OnLost;

            try
            {

                moResponder.Revoke(iso2.ContractCertificate!, RevocationReason.CessationOfOperation);

                var first      = await ccpAPI.CleanUp();
                var remaining  = await ccpAPI.Store.GetDefault(pcid);
                var lostSoFar  = lost.Count;

                moResponder.Revoke(iso20.ContractCertificate!, RevocationReason.CessationOfOperation);

                var second     = await ccpAPI.CleanUp();

                Assert.Multiple(() => {
                    Assert.That(first,      Is.EqualTo(1));
                    Assert.That(remaining.Select(contract => contract.ContractCertificate),  Is.EqualTo(new[] { iso20.ContractCertificate }));
                    Assert.That(lostSoFar,  Is.Zero);
                    Assert.That(second,     Is.EqualTo(1));
                    Assert.That(lost,       Is.EqualTo(new[] { emaId }));
                });

            }
            finally
            {
                ccpAPI.OnDefaultContractLost -= OnLost;
            }

        }

        #endregion


        #region A_root_is_recognized_however_its_name_is_written()

        [Test]
        public void A_root_is_recognized_however_its_name_is_written()
        {

            var root     = pki.V2GRoot.Certificate;
            var usual    = V2GRootCertificateId.From(root);

            Assert.Multiple(() => {
                Assert.That(usual.Names(root),                                                                  Is.True);
                Assert.That((usual with { IssuerName   = usual.IssuerName.Replace("=", " = ") }).Names(root),   Is.True);
                Assert.That((usual with { SerialNumber = "00" + usual.SerialNumber }).Names(root),              Is.True);
                Assert.That((usual with { SerialNumber = usual.SerialNumber + "1" }).Names(root),               Is.False);
                Assert.That((usual with { IssuerName   = "CN=Somebody Else" }).Names(root),                     Is.False);
                Assert.That((usual with { IssuerName   = "not a name" }).Names(root),                           Is.False);
                Assert.That(usual.Names(pki.OEMRoot.Certificate),                                               Is.False);
            });

        }

        #endregion

        #region A_manufacturer_only_collects_what_its_car_can_use()

        [Test]
        public async Task A_manufacturer_only_collects_what_its_car_can_use()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var oem           = Manufacturer();
            var root          = pki.V2GRoot.Certificate.SHA256Fingerprint;

            var fitting       = await oem.ProvideSignedContractData(emaId, pcid,
                                                                    XSDMsgDefNamespace:                XSD_MsgDefNamespace.ISO15118_2,
                                                                    CpsV2GRootCertificateFingerprint:  root.ToLowerInvariant());
            var otherIso      = await oem.ProvideSignedContractData(emaId, pcid, XSDMsgDefNamespace: XSD_MsgDefNamespace.ISO15118_20);
            var otherRoot     = await oem.ProvideSignedContractData(emaId, pcid, CpsV2GRootCertificateFingerprint: pki.OEMRoot.Certificate.SHA256Fingerprint);

            Assert.Multiple(() => {
                Assert.That(fitting.  IsSuccess,       Is.True, fitting.Error?.ToString());
                Assert.That(otherIso. HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(otherRoot.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.NotFound));
            });

        }

        #endregion

        #region A_contract_a_manufacturer_collects_counts_as_delivered()

        [Test]
        public async Task A_contract_a_manufacturer_collects_counts_as_delivered()
        {

            var delivered = new List<EMA_Id>();

            Task OnDelivered(SignedContractData contract)
            {
                delivered.Add(contract.EMAId);
                return Task.CompletedTask;
            }

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            ccpAPI.OnContractDelivered += OnDelivered;

            try
            {

                await Manufacturer().ProvideSignedContractData(emaId, PCID.Parse("ECD99999999999999"));
                Assert.That(delivered,  Is.Empty, "Nothing was handed over.");

                await Manufacturer().ProvideSignedContractData(emaId, pcid);
                Assert.That(delivered,  Is.EqualTo(new[] { emaId }));

            }
            finally
            {
                ccpAPI.OnContractDelivered -= OnDelivered;
            }

        }

        #endregion

        #region A_car_of_a_manufacturer_nobody_admitted_gets_no_contract(IncludeSubCAs)

        /// <summary>
        /// Anybody can make a certificate that names somebody else's car, and sign a request with it.
        /// </summary>
        [Test]
        public async Task A_car_of_a_manufacturer_nobody_admitted_gets_no_contract([Values] Boolean IncludeSubCAs)
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var impostor   = new PnCTestPKI(Name: "Impostor").IssueProvisioningCertificate(pcid);

            var response   = await ChargePointOperator().GetSignedContractData(
                                       TestContractDataCodec.EncodeInstallationRequest(impostor, IncludeSubCAs: IncludeSubCAs)
                                   );

            Assert.Multiple(() => {
                Assert.That(response.IsSuccess,          Is.False);
                Assert.That(response.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error?.ToString(),  Does.Contain("not acceptable"));
            });

        }

        #endregion

        #region A_car_whose_certificate_has_expired_gets_no_contract()

        [Test]
        public async Task A_car_whose_certificate_has_expired_gets_no_contract()
        {

            // A certificate counts in whole seconds, so this one is over at once.
            var old        = pki.IssueProvisioningCertificate(pcid, TimeSpan.FromMilliseconds(1));

            await PublishVehicle(old);
            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var response   = await ChargePointOperator().GetSignedContractData(TestContractDataCodec.EncodeInstallationRequest(old));

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error?.ToString(),  Does.Contain("not valid at"));
            });

        }

        #endregion

        #region A_car_whose_certificate_has_been_revoked_gets_no_contract()

        [Test]
        public async Task A_car_whose_certificate_has_been_revoked_gets_no_contract()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var before     = await ChargePointOperator().GetSignedContractData(PlugIn());

            oemResponder.Revoke(vehicle.Certificate, RevocationReason.KeyCompromise);

            var after      = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.Multiple(() => {
                Assert.That(before.Data?.Installed,   Is.True, before.Error?.ToString());
                Assert.That(after.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(after.Error?.ToString(),  Does.Contain("revoked"));
            });

        }

        #endregion

        #region A_published_car_is_served_while_the_responder_is_down(Hangs)

        /// <summary>
        /// The provisioning certificate pool asked before it published the car. Whether every car of
        /// a manufacturer can charge must not hang on one server. For a car nobody published, nobody
        /// has ever asked.
        /// </summary>
        [Test]
        public async Task A_published_car_is_served_while_the_responder_is_down([Values] Boolean Hangs)
        {

            await using var server  = new DisposableServer(await HTTPServer.StartNew());

            var pool      = new CCP_HTTPAPI(server.HTTPServer,
                                            rcpAPI.Store,
                                            AccessTokenValidator:  tokenIssuer,
                                            RevocationCheck:       async (_, _, cancellationToken) => {
                                                                       if (Hangs)
                                                                           await Task.Delay(TimeSpan.FromMinutes(1), cancellationToken);
                                                                       return OCSPResult.Unknown("Out of order.");
                                                                   },
                                            Vehicles:              pcpAPI.Store);

            await pool.Store.Add(NewContract(emaId, vehicle));

            var cpo       = new CCP_HTTPClient(URL.Parse($"http://127.0.0.1:{server.HTTPServer.TCPPort}"), TokenFor(OPCPRole.CPO));
            var plugIn    = TestContractDataCodec.EncodeInstallationRequest(vehicle, IncludeSubCAs: true);
            var watch     = System.Diagnostics.Stopwatch.StartNew();

            var published = await cpo.GetSignedContractData(plugIn);
            var waited    = watch.Elapsed;

            await pcpAPI.Store.Remove(pcid);

            var unknown   = await cpo.GetSignedContractData(plugIn);

            Assert.Multiple(() => {
                Assert.That(published.Data?.Installed,   Is.True, published.Error?.ToString());
                Assert.That(waited,                      Is.LessThan(TimeSpan.FromSeconds(4.5)), "The station has to answer the car by then.");
                Assert.That(unknown.HTTPStatusCode,      Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(unknown.Error?.ToString(),   Does.Contain("could not be established"));
            });

        }

        #endregion

        #region A_car_nobody_published_has_to_bring_its_own_authorities()

        /// <summary>
        /// In ISO 15118-20 a car sends the authorities above its certificate, in ISO 15118-2 it cannot.
        /// Then it is simply not found, which is an answer it can read.
        /// </summary>
        [Test]
        public async Task A_car_nobody_published_has_to_bring_its_own_authorities()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));
            await pcpAPI.Store.Remove(pcid);

            var alone      = await ChargePointOperator().GetSignedContractData(TestContractDataCodec.EncodeInstallationRequest(vehicle));
            var complete   = await ChargePointOperator().GetSignedContractData(TestContractDataCodec.EncodeInstallationRequest(vehicle, IncludeSubCAs: true));

            Assert.Multiple(() => {
                Assert.That(alone.HTTPStatusCode,      Is.EqualTo(HTTPStatusCode.NotFound));
                Assert.That(alone.Data?.Installed,     Is.False);
                Assert.That(complete.Data?.Installed,  Is.True, complete.Error?.ToString());
            });

        }

        #endregion

        #region A_request_somebody_changed_on_the_way_is_refused()

        [Test]
        public async Task A_request_somebody_changed_on_the_way_is_refused()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var request    = JObject.Parse(Encoding.UTF8.GetString(PlugIn()));
            var payload    = Encoding.UTF8.GetString(Convert.FromBase64String(request.Value<String>("payload")!));

            request["payload"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload.Replace("\"maximumContractCertificateChains\":1",
                                                                                               "\"maximumContractCertificateChains\":2")));

            var response   = await ChargePointOperator().GetSignedContractData(Encoding.UTF8.GetBytes(request.ToString()));

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode,     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error?.ToString(),  Does.Contain("signature"));
            });

        }

        #endregion

        #region The_session_of_the_car_comes_back_in_the_answer()

        /// <summary>
        /// ISO 15118 wants every message of a session to carry its identification, so a car would
        /// drop an answer without the right one.
        /// </summary>
        [Test]
        public async Task The_session_of_the_car_comes_back_in_the_answer()
        {

            static String? SessionOf(OPCPResponse<InstalledContract> Response)
                => JObject.Parse(Encoding.UTF8.GetString(Response.Data!.CertificateInstallationRes)).Value<String>("sessionID");

            var request    = TestContractDataCodec.EncodeInstallationRequest(vehicle, SessionId: [ 0x01, 0xAB, 0xFF ]);

            var nothing    = await ChargePointOperator().GetSignedContractData(request);

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var installed  = await ChargePointOperator().GetSignedContractData(request);
            var collected  = await Manufacturer().ProvideSignedContractData(emaId, pcid, "0123456789abcdef");
            var without    = await Manufacturer().ProvideSignedContractData(emaId, pcid);

            Assert.Multiple(() => {
                Assert.That(SessionOf(nothing),    Is.EqualTo("01ABFF"), "A refusal belongs to a session as well.");
                Assert.That(SessionOf(installed),  Is.EqualTo("01ABFF"));
                Assert.That(SessionOf(collected),  Is.EqualTo("0123456789ABCDEF"));
                Assert.That(SessionOf(without),    Is.Null);
            });

        }

        #endregion

        #region A_session_that_is_none_is_refused(SessionId)

        [TestCase("0123456789ABCDEF01")]
        [TestCase("ABC")]
        [TestCase("not hex!")]
        public async Task A_session_that_is_none_is_refused(String SessionId)
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle));

            var response = await Manufacturer().ProvideSignedContractData(emaId, pcid, SessionId);

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error?.FirstMessage,  Does.StartWith("Invalid SessionID format"));
            });

        }

        #endregion


        #region Deleting_a_contract_revokes_its_certificate()

        /// <summary>
        /// A deleted contract whose certificate is still good can still be charged under.
        /// </summary>
        [Test]
        public async Task Deleting_a_contract_revokes_its_certificate()
        {

            var contract  = NewContract(emaId, vehicle);
            await Signer().AddSignedContractData(contract);

            var before    = moResponder.IsRevoked(contract.ContractCertificate!);
            var deleted   = await MobilityOperator().DeleteSignedContractData(emaId);

            Assert.Multiple(async () => {
                Assert.That(before,                                                 Is.False);
                Assert.That(deleted.IsSuccess,                                      Is.True, deleted.Error?.ToString());
                Assert.That(moResponder.IsRevoked(contract.ContractCertificate!),   Is.True);
                Assert.That(await ccpAPI.Store.Get(emaId),                          Is.Empty);
            });

        }

        #endregion

        #region A_contract_can_be_deleted_without_revoking_it()

        [Test]
        public async Task A_contract_can_be_deleted_without_revoking_it()
        {

            var contract  = NewContract(emaId, vehicle);
            await Signer().AddSignedContractData(contract);

            var deleted   = await MobilityOperator().DeleteSignedContractData(emaId, SkipRevocation: true);

            Assert.Multiple(async () => {
                Assert.That(deleted.IsSuccess,                                      Is.True, deleted.Error?.ToString());
                Assert.That(moResponder.IsRevoked(contract.ContractCertificate!),   Is.False);
                Assert.That(await ccpAPI.Store.Get(emaId),                          Is.Empty);
            });

        }

        #endregion

        #region A_contract_of_an_operators_own_PKI_is_for_that_operator_to_revoke()

        [Test]
        public async Task A_contract_of_an_operators_own_PKI_is_for_that_operator_to_revoke()
        {

            var revokedBefore  = moResponder.RevokedCount;

            await Signer().AddSignedContractData(NewContract(emaId, vehicle, OwnPKI: true));

            var deleted        = await MobilityOperator().DeleteSignedContractData(emaId);

            Assert.Multiple(async () => {
                Assert.That(deleted.IsSuccess,               Is.True, deleted.Error?.ToString());
                Assert.That(moResponder.RevokedCount,        Is.EqualTo(revokedBefore));
                Assert.That(await ccpAPI.Store.Get(emaId),   Is.Empty);
            });

        }

        #endregion

        #region A_contract_that_cannot_be_revoked_stays_unless_its_car_is_gone()

        /// <summary>
        /// Deleting it anyway would leave a good certificate that nobody remembers. When the car is
        /// gone the contract goes too, and somebody is told what is left to do.
        /// </summary>
        [Test]
        public async Task A_contract_that_cannot_be_revoked_stays_unless_its_car_is_gone()
        {

            // A pool of its own, whose authority is out of order.
            await using var server  = new DisposableServer(await HTTPServer.StartNew());

            var vehicles  = new PCP_HTTPAPI(server.HTTPServer, rcpAPI.Store, AccessTokenValidator: tokenIssuer);

            var pool      = new CCP_HTTPAPI(server.HTTPServer,
                                            rcpAPI.Store,
                                            AccessTokenValidator:       tokenIssuer,
                                            RevokeContractCertificate:  (_, _, _) => throw new InvalidOperationException("The HSM is on fire."));

            pool.AttachTo(vehicles);

            var failures  = new List<(EMA_Id, String)>();

            pool.OnContractRevocationFailed += (contract, reason) => {
                failures.Add((contract.EMAId, reason));
                return Task.CompletedTask;
            };

            var url       = URL.Parse($"http://127.0.0.1:{server.HTTPServer.TCPPort}");
            var oem       = new PCP_HTTPClient(url, TokenFor([ OPCPRole.OEM ], [ pcid.WMI ]));

            await oem.AddOEMProvCert(new ProvisioningCertificate(vehicle.Certificate,
                                                                 pki.OEMSubCA1.Certificate,
                                                                 pki.OEMSubCA2.Certificate));

            await pool.Store.Add(NewContract(emaId, vehicle));

            var deleted   = await new CCP_HTTPClient(url, TokenFor([ OPCPRole.MO ], null, [ emaId.ProviderId ])).
                                      DeleteSignedContractData(emaId);

            var kept      = (await pool.Store.Get(emaId)).SingleOrDefault();

            var forgotten = await oem.DeleteOEMProvCert(pcid);

            Assert.Multiple(async () => {
                Assert.That(deleted.HTTPStatusCode,        Is.EqualTo(HTTPStatusCode.InternalServerError));
                Assert.That(kept,                          Is.Not.Null);
                Assert.That(forgotten.IsSuccess,           Is.True, forgotten.Error?.ToString());
                Assert.That(await pool.Store.Get(emaId),   Is.Empty);
                Assert.That(failures,                      Is.EqualTo(new[] { (emaId, "The HSM is on fire.") }));
            });

        }

        private sealed class DisposableServer(HTTPServer HTTPServer) : IAsyncDisposable
        {

            public HTTPServer HTTPServer { get; } = HTTPServer;

            public async ValueTask DisposeAsync()
                => await HTTPServer.Stop();

        }

        #endregion

        #region A_renewed_contract_is_not_removed_in_place_of_the_old_one()

        [Test]
        public async Task A_renewed_contract_is_not_removed_in_place_of_the_old_one()
        {

            var store    = new InMemoryContractDataStore();
            var old      = NewContract(emaId, vehicle);
            var renewed  = NewContract(emaId, vehicle);

            await store.Add(old);
            await store.Add(renewed);

            Assert.Multiple(async () => {
                Assert.That(await store.Remove(old),      Is.Null);
                Assert.That(await store.Get   (emaId),    Is.Not.Empty);
                Assert.That(await store.Remove(renewed),  Is.Not.Null);
            });

        }

        #endregion


        #region A_contract_that_is_over_is_neither_accepted_nor_handed_out()

        [Test]
        public async Task A_contract_that_is_over_is_neither_accepted_nor_handed_out()
        {

            // Certificates count in whole seconds, so this one ends before it is used.
            var over       = NewContract(emaId, vehicle, LifeTime: TimeSpan.FromMilliseconds(1));

            await Task.Delay(TimeSpan.FromSeconds(1.1));

            var refused    = await Signer().AddSignedContractData(over);

            // What expires while it is in the pool gets past that check.
            await ccpAPI.Store.Add(over);

            var installed  = await ChargePointOperator().GetSignedContractData(PlugIn());

            Assert.Multiple(() => {
                Assert.That(refused.HTTPStatusCode,       Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(refused.Error?.FirstMessage,  Is.EqualTo("The validUntil date of contract certificate is in the past."));
                Assert.That(installed.Data!.Installed,    Is.False);
            });

        }

        #endregion

        #region Contracts_that_are_over_or_revoked_are_cleaned_away()

        [Test]
        public async Task Contracts_that_are_over_or_revoked_are_cleaned_away()
        {

            var removed   = new List<EMA_Id>();
            var lost      = new List<EMA_Id>();

            Task OnRemoved(SignedContractData contract)     { removed.Add(contract.EMAId); return Task.CompletedTask; }
            Task OnLost   (PCID _, EMA_Id emaId)            { lost.   Add(emaId);          return Task.CompletedTask; }

            var first     = NewContract(emaId,  vehicle, LifeTime: TimeSpan.FromDays(30));
            var second    = NewContract(emaId2, vehicle, LifeTime: TimeSpan.FromDays(60));

            await Signer().AddSignedContractData(first);
            await Signer().AddSignedContractData(second);

            ccpAPI.OnContractRemoved      += OnRemoved;
            ccpAPI.OnDefaultContractLost  += OnLost;

            try
            {

                var nothing  = await ccpAPI.CleanUp();
                var expired  = await ccpAPI.CleanUp(DateTimeOffset.UtcNow.AddDays(31));

                Assert.Multiple(() => {
                    Assert.That(nothing,  Is.Zero);
                    Assert.That(expired,  Is.EqualTo(1));
                    Assert.That(removed,  Is.EqualTo(new[] { emaId }));
                    Assert.That(lost,     Is.EqualTo(new[] { emaId }), "It was the default.");
                });

                moResponder.Revoke(second.ContractCertificate!, RevocationReason.CessationOfOperation);

                var revoked  = await ccpAPI.CleanUp();

                Assert.Multiple(async () => {
                    Assert.That(revoked,                       Is.EqualTo(1));
                    Assert.That(removed,                       Is.EqualTo(new[] { emaId, emaId2 }));
                    Assert.That(await ccpAPI.Store.GetAll(),   Is.Empty);
                });

            }
            finally
            {
                ccpAPI.OnContractRemoved      -= OnRemoved;
                ccpAPI.OnDefaultContractLost  -= OnLost;
            }

        }

        #endregion

        #region A_contract_nobody_can_say_anything_about_stays()

        /// <summary>
        /// There is no responder for an operator's own authority here. That is not a verdict.
        /// </summary>
        [Test]
        public async Task A_contract_nobody_can_say_anything_about_stays()
        {

            await Signer().AddSignedContractData(NewContract(emaId, vehicle, OwnPKI: true));

            Assert.That(await ccpAPI.CleanUp(),             Is.Zero);
            Assert.That(await ccpAPI.Store.Get(emaId),      Is.Not.Empty);

        }

        #endregion


        #region (private) BelowTheManufacturer()

        /// <summary>
        /// A certificate that calls itself a provisioning service, issued below a manufacturer's root.
        /// </summary>
        private IssuedCertificate BelowTheManufacturer()
        {

            var keyPair = PKIFactory.GenerateECCKeyPair("secp256r1");

            return new IssuedCertificate(
                       V2GLeafProfile.ContractDataSigner.Issue("Somebody", keyPair.Public, pki.OEMSubCA2, TimeSpan.FromDays(1)),
                       keyPair,
                       pki.OEMSubCA2
                   );

        }

        #endregion

        #region (private) AnotherV2GRoot(), AlsoSignedBy(Signer, Contract), WhatACarGets(Roots)

        /// <summary>
        /// A second V2G root, admitted like the first one.
        /// </summary>
        private async Task<PnCTestPKI> AnotherV2GRoot()
        {

            var elsewhere = new PnCTestPKI(Name: "Elsewhere");

            await rcpAPI.Store.Add(new RootCertificate(RootCertificateType.V2G, elsewhere.V2GRoot.Certificate));

            return elsewhere;

        }

        /// <summary>
        /// The very same contract, signed by somebody else.
        /// </summary>
        private static SignedContractData AlsoSignedBy(IssuedCertificate   Signer,
                                                       SignedContractData  Contract)
        {

            Assert.That(new TestContractDataCodec().TryReadSignedContractData(Contract.SignedContractDataXML, out var data, out var why),
                        Is.True, why);

            return new SignedContractData(
                       Contract.EMAId,
                       Contract.PCID,
                       TestContractDataCodec.SignContractData(
                           data!,
                           Contract.EMAId,
                           Contract.PCID,
                           Signer.Certificate,
                           Signer.PrivateKey,
                           Signer.SubCAs
                       ),
                       Contract.XSDMsgDefNamespace
                   );

        }

        /// <summary>
        /// Plug in a car that trusts the given V2G roots, and look into what it gets: the root its
        /// signer really chains to, and the contract certificate. Null when it gets nothing.
        /// </summary>
        private async Task<(String? SignedUnder, String? ContractCertificate)> WhatACarGets(params PnCCertificate[] Roots)
        {

            var answer    = await ChargePointOperator().GetSignedContractData(
                                TestContractDataCodec.EncodeInstallationRequest(vehicle, Roots.Select(V2GRootCertificateId.From))
                            );

            if (answer.Data?.Installed != true)
                return (null, null);

            var codec     = new TestContractDataCodec();
            var signed    = Convert.FromBase64String(
                                JObject.Parse(Encoding.UTF8.GetString(answer.Data.CertificateInstallationRes)).
                                        Value<String>("signedContractData")!
                            );

            Assert.That(codec.TryReadSigner            (signed, out var signer, out var subCAs, out var noSigner),  Is.True, noSigner);
            Assert.That(codec.TryReadSignedContractData(signed, out var data,                   out var noData),    Is.True, noData);

            var validation = PnCChainValidator.ValidateContractDataSigner(signer!, subCAs!, Roots);

            Assert.That(validation.IsValid,  Is.True, validation.Reason);
            Assert.That(answer.Data.CpsV2GRootCertificateFingerprint,  Is.EqualTo(validation.Anchor!.SHA256Fingerprint));

            return (validation.Anchor.SHA256Fingerprint, data!.ContractCertificate.SHA256Fingerprint);

        }

        #endregion

        #region (private) SignedBy(Signer, PCID, WithChain = true)

        /// <summary>
        /// The usual contract, filed for the given vehicle and signed by the given certificate.
        /// </summary>
        private SignedContractData SignedBy(IssuedCertificate  Signer,
                                            PCID               PCID,
                                            Boolean            WithChain   = true)
        {

            var usual = NewContract(emaId, vehicle);

            Assert.That(new TestContractDataCodec().TryReadSignedContractData(usual.SignedContractDataXML, out var data, out var why),
                        Is.True, why);

            return new SignedContractData(
                       emaId,
                       PCID,
                       TestContractDataCodec.SignContractData(
                           data!,
                           emaId,
                           PCID,
                           Signer.Certificate,
                           Signer.PrivateKey,
                           WithChain ? Signer.SubCAs : null
                       ),
                       usual.XSDMsgDefNamespace
                   );

        }

        #endregion

    }

}
