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

using System.Collections.Concurrent;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// What happened when a provisioning certificate was published.
    /// </summary>
    /// <param name="Certificate">The chain as the pool now holds it.</param>
    /// <param name="Replaced">
    /// Whether it took the place of one already there. The first one for the other generation of
    /// ISO 15118 does not.
    /// </param>
    /// <param name="KeyChanged">
    /// Whether the vehicle's key for this generation changed with it. This is the workshop case: a
    /// vehicle whose key pair was replaced cannot use any contract issued against the old one, and the
    /// specification has the pool delete them rather than leave them to fail at a charging station.
    /// </param>
    public sealed record ProvisioningCertificateStored(ProvisioningCertificate  Certificate,
                                                       Boolean                  Replaced,
                                                       Boolean                  KeyChanged);


    /// <summary>
    /// Where a Provisioning Certificate Pool keeps the certificates vehicles were born with.
    /// </summary>
    /// <remarks>
    /// The generations of ISO 15118 need keys on different curves, so a vehicle that speaks both has
    /// two certificates with the same PCID. There is at most one for each generation (see
    /// <see cref="ProvisioningCertificate.Generation"/>).
    /// </remarks>
    public interface IProvisioningCertificateStore
    {

        /// <summary>
        /// Publish a provisioning certificate, replacing whatever was there for the same vehicle and
        /// the same generation of ISO 15118.
        /// </summary>
        /// <param name="Certificate">A validated provisioning certificate chain.</param>
        Task<ProvisioningCertificateStored> Add(ProvisioningCertificate Certificate);

        /// <summary>
        /// Return the provisioning certificates of the given vehicle: none, one, or one for each
        /// generation of ISO 15118, that for ISO 15118-2 first.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        Task<IReadOnlyList<ProvisioningCertificate>> Get(PCID PCID);

        /// <summary>
        /// Whether the pool holds a certificate for the given vehicle, of whatever generation.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        Task<Boolean> Contains(PCID PCID);

        /// <summary>
        /// Depublish a vehicle, with all of its provisioning certificates.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <returns>What was removed, which is nothing when the vehicle was not there.</returns>
        Task<IReadOnlyList<ProvisioningCertificate>> Remove(PCID PCID);

        /// <summary>
        /// Depublish one provisioning certificate, and leave the one for the other generation of
        /// ISO 15118 alone.
        /// </summary>
        /// <param name="Certificate">
        /// A provisioning certificate. It is only depublished while it is still there, and not one
        /// that has replaced it in the meantime.
        /// </param>
        /// <returns>What was removed, or null when it was not there any more.</returns>
        Task<ProvisioningCertificate?> Remove(ProvisioningCertificate Certificate);

        /// <summary>
        /// All vehicles the pool holds a certificate for, optionally of one manufacturer only.
        /// </summary>
        /// <param name="WMI">An optional manufacturer to filter by.</param>
        Task<IEnumerable<PCID>> GetAll(WMI? WMI = null);

    }


    /// <summary>
    /// A Provisioning Certificate Pool that keeps its vehicles in memory.
    /// </summary>
    public class InMemoryProvisioningCertificateStore : IProvisioningCertificateStore
    {

        #region Data

        /// <summary>
        /// The certificates of each vehicle, never none.
        /// </summary>
        private readonly ConcurrentDictionary<PCID, IReadOnlyList<ProvisioningCertificate>>  certificates  = [];

        /// <summary>
        /// Held by everything that decides what to write from what is already there.
        /// </summary>
        private readonly Lock                                                                writing       = new ();

        #endregion

        #region Properties

        /// <summary>
        /// How many vehicles the pool holds a certificate for.
        /// </summary>
        public Int32 Count
            => certificates.Count;

        #endregion


        #region Add     (Certificate)

        /// <summary>
        /// Publish a provisioning certificate, replacing whatever was there for the same vehicle and
        /// the same generation of ISO 15118.
        /// </summary>
        /// <param name="Certificate">A validated provisioning certificate chain.</param>
        public Task<ProvisioningCertificateStored> Add(ProvisioningCertificate Certificate)
        {

            var pcid = Certificate.PCID
                           ?? throw new ArgumentException("The given certificate does not name a vehicle!",
                                                          nameof(Certificate));

            lock (writing)
            {

                var held      = certificates.GetValueOrDefault(pcid, []);
                var previous  = held.FirstOrDefault(certificate => certificate.Generation.IsSameGenerationAs(Certificate.Generation));

                certificates[pcid] = [.. held.Where  (certificate => !ReferenceEquals(certificate, previous)).
                                              Append (Certificate).
                                              OrderBy(certificate => certificate.Generation.IsISO15118_2 ? 0 : 1)];

                return Task.FromResult(
                           new ProvisioningCertificateStored(
                               Certificate,
                               previous is not null,
                               previous is not null && !previous.HasSameKeyAs(Certificate)
                           )
                       );

            }

        }

        #endregion

        #region Get     (PCID)

        /// <summary>
        /// Return the provisioning certificates of the given vehicle: none, one, or one for each
        /// generation of ISO 15118, that for ISO 15118-2 first.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IReadOnlyList<ProvisioningCertificate>> Get(PCID PCID)

            => Task.FromResult(certificates.GetValueOrDefault(PCID, []));

        #endregion

        #region Contains(PCID)

        /// <summary>
        /// Whether the pool holds a certificate for the given vehicle, of whatever generation.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<Boolean> Contains(PCID PCID)

            => Task.FromResult(certificates.ContainsKey(PCID));

        #endregion

        #region Remove  (PCID)

        /// <summary>
        /// Depublish a vehicle, with all of its provisioning certificates.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IReadOnlyList<ProvisioningCertificate>> Remove(PCID PCID)
        {
            lock (writing)
            {
                return Task.FromResult(
                           certificates.TryRemove(PCID, out var gone)
                               ? gone
                               : []
                       );
            }
        }

        #endregion

        #region Remove  (Certificate)

        /// <summary>
        /// Depublish one provisioning certificate, and leave the one for the other generation of
        /// ISO 15118 alone.
        /// </summary>
        /// <param name="Certificate">A provisioning certificate, which is only removed while it is still there.</param>
        public Task<ProvisioningCertificate?> Remove(ProvisioningCertificate Certificate)
        {

            if (Certificate.PCID is not PCID pcid)
                return Task.FromResult<ProvisioningCertificate?>(null);

            lock (writing)
            {

                var held  = certificates.GetValueOrDefault(pcid, []);
                var gone  = held.FirstOrDefault(certificate => certificate.VehicleCertificate == Certificate.VehicleCertificate);

                if (gone is null)
                    return Task.FromResult<ProvisioningCertificate?>(null);

                if (held.Count == 1)
                    certificates.TryRemove(pcid, out _);
                else
                    certificates[pcid] = [.. held.Where(certificate => !ReferenceEquals(certificate, gone))];

                return Task.FromResult<ProvisioningCertificate?>(gone);

            }

        }

        #endregion

        #region GetAll  (WMI = null)

        /// <summary>
        /// All vehicles the pool holds a certificate for, optionally of one manufacturer only.
        /// </summary>
        /// <param name="WMI">An optional manufacturer to filter by.</param>
        public Task<IEnumerable<PCID>> GetAll(WMI? WMI = null)

            => Task.FromResult<IEnumerable<PCID>>(
                   [.. certificates.Keys.
                           Where  (pcid => !WMI.HasValue || pcid.WMI == WMI.Value).
                           OrderBy(pcid => pcid.ToString())]
               );

        #endregion

    }

}
