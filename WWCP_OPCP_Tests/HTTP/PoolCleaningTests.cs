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

using cloud.charging.open.protocols.opcp.Tests.Infrastructure;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.HTTP
{

    /// <summary>
    /// Getting rid of what is no longer good. CCPTests has what the contract pool does.
    /// </summary>
    [TestFixture]
    public class PoolCleaningTests : AOPCPEcosystemTests
    {

        #region Data

        private static readonly PCID    pcid    = PCID.  Parse("ECD12345671234567");
        private static readonly PCID    pcid2   = PCID.  Parse("ECD76543217654321");
        private static readonly EMA_Id  emaId   = EMA_Id.Parse("DEECD123456789");

        private ProvisioningCertificate Publish(IssuedCertificate Vehicle)

            => new (Vehicle.Certificate,
                    pki.OEMSubCA1.Certificate,
                    pki.OEMSubCA2.Certificate);

        #endregion


        #region Cars_whose_certificates_are_over_or_revoked_go_with_their_contracts()

        [Test]
        public async Task Cars_whose_certificates_are_over_or_revoked_go_with_their_contracts()
        {

            var expiring  = pki.IssueProvisioningCertificate(pcid,  TimeSpan.FromDays(30));
            var staying   = pki.IssueProvisioningCertificate(pcid2, TimeSpan.FromDays(60));

            await pcpAPI.Store.Add(Publish(expiring));
            await pcpAPI.Store.Add(Publish(staying));
            await ccpAPI.Store.Add(NewContract(emaId, expiring));

            var nothing   = await pcpAPI.CleanUp();
            var expired   = await pcpAPI.CleanUp(DateTimeOffset.UtcNow.AddDays(31));

            Assert.Multiple(async () => {
                Assert.That(nothing,                          Is.Zero);
                Assert.That(expired,                          Is.EqualTo(1));
                Assert.That(await pcpAPI.Store.GetAll(),      Is.EqualTo(new[] { pcid2 }));
                Assert.That(await ccpAPI.Store.Get(emaId),    Is.Empty);
            });

            oemResponder.Revoke(staying.Certificate, RevocationReason.KeyCompromise);

            Assert.That(await pcpAPI.CleanUp(),               Is.EqualTo(1));
            Assert.That(await pcpAPI.Store.GetAll(),          Is.Empty);

        }

        #endregion

        #region One_certificate_that_is_over_leaves_the_other_generation_alone()

        /// <summary>
        /// A car that speaks both generations of ISO 15118 goes on speaking the other one.
        /// </summary>
        [Test]
        public async Task One_certificate_that_is_over_leaves_the_other_generation_alone()
        {

            var otherPKI  = await AdmitOtherGeneration();
            var expiring  = pki.     IssueProvisioningCertificate(pcid, TimeSpan.FromDays(30));
            var staying   = otherPKI.IssueProvisioningCertificate(pcid, TimeSpan.FromDays(60));

            await pcpAPI.Store.Add(Publish(expiring));
            await pcpAPI.Store.Add(new ProvisioningCertificate(staying.Certificate,
                                                               otherPKI.OEMSubCA1.Certificate,
                                                               otherPKI.OEMSubCA2.Certificate));

            await ccpAPI.Store.Add(NewContract(emaId, expiring));
            await ccpAPI.Store.Add(NewContract(emaId, staying, For: XSD_MsgDefNamespace.ISO15118_20, PKI: otherPKI));

            Assert.That(await pcpAPI.CleanUp(DateTimeOffset.UtcNow.AddDays(31)),  Is.EqualTo(1));

            Assert.Multiple(async () => {
                Assert.That((await pcpAPI.Store.Get(pcid)). Single().VehicleCertificate,   Is.EqualTo(staying.Certificate));
                Assert.That((await ccpAPI.Store.Get(emaId)).Single().XSDMsgDefNamespace,   Is.EqualTo(XSD_MsgDefNamespace.ISO15118_20));
            });

            Assert.That(await pcpAPI.CleanUp(DateTimeOffset.UtcNow.AddDays(61)),  Is.EqualTo(1));

            Assert.Multiple(async () => {
                Assert.That(await pcpAPI.Store.GetAll(),      Is.Empty);
                Assert.That(await ccpAPI.Store.Get(emaId),    Is.Empty);
            });

        }

        #endregion

        #region A_root_that_is_over_goes_and_what_is_below_it_stays()

        [Test]
        public async Task A_root_that_is_over_goes_and_what_is_below_it_stays()
        {

            await SeedRootCertificates();
            await pcpAPI.Store.Add(Publish(pki.IssueProvisioningCertificate(pcid)));

            var nothing  = await rcpAPI.CleanUp();
            var all      = await rcpAPI.CleanUp(DateTimeOffset.UtcNow.AddYears(200));

            Assert.Multiple(async () => {
                Assert.That(nothing,                        Is.Zero);
                Assert.That(all,                            Is.EqualTo(3));
                Assert.That(await rcpAPI.Store.GetAll(),    Is.Empty);
                Assert.That(await pcpAPI.Store.GetAll(),    Is.EqualTo(new[] { pcid }));
            });

        }

        #endregion

        #region A_republished_car_is_not_removed_in_place_of_the_old_one()

        [Test]
        public async Task A_republished_car_is_not_removed_in_place_of_the_old_one()
        {

            var store  = new InMemoryProvisioningCertificateStore();
            var old    = Publish(pki.IssueProvisioningCertificate(pcid));
            var newer  = Publish(pki.IssueProvisioningCertificate(pcid));

            await store.Add(old);
            await store.Add(newer);

            Assert.Multiple(async () => {
                Assert.That(await store.Remove(old),          Is.Null);
                Assert.That(await store.Get   (pcid),         Has.Exactly(1).Items);
                Assert.That(await store.Remove(newer),        Is.Not.Null);
                Assert.That(await store.Get   (pcid),         Is.Empty);
            });

        }

        #endregion


        #region The_cleaner_comes_back_and_survives_a_pool_that_does_not_work()

        private sealed class Pool(Action OnCleaning) : ICleanablePool
        {

            private Int32 count;

            public readonly TaskCompletionSource CameBack = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public Task<UInt32> CleanUp(DateTimeOffset?    Timestamp           = null,
                                        CancellationToken  CancellationToken   = default)
            {

                if (Interlocked.Increment(ref count) == 3)
                    CameBack.TrySetResult();

                OnCleaning();

                return Task.FromResult(2U);

            }

        }

        [Test]
        public async Task The_cleaner_comes_back_and_survives_a_pool_that_does_not_work()
        {

            var broken   = new Pool(() => throw new InvalidOperationException("No connection."));
            var working  = new Pool(() => { });
            var errors   = new System.Collections.Concurrent.ConcurrentBag<ICleanablePool>();

            var cleaner  = new PoolCleaner([ broken, working ], TimeSpan.FromMilliseconds(10));
            cleaner.OnError += (pool, _) => errors.Add(pool);

            Assert.That(await cleaner.CleanUp(),  Is.EqualTo(2));

            cleaner.Start();
            cleaner.Start();

            await working.CameBack.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await cleaner.DisposeAsync();

            Assert.Multiple(() => {
                Assert.That(errors,                       Is.Not.Empty);
                Assert.That(errors,                       Has.All.SameAs(broken));
                Assert.That(() => cleaner.Start(),        Throws.InstanceOf<ObjectDisposedException>());
            });

        }

        #endregion

    }

}
