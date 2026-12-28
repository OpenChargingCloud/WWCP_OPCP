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
    /// What happened when a contract was filed.
    /// </summary>
    /// <param name="Contract">The contract as the pool now holds it.</param>
    /// <param name="Replaced">
    /// Whether the EMAID was there already: with another certificate, or with this one and a
    /// signature more or less.
    /// </param>
    public sealed record ContractDataStored(SignedContractData  Contract,
                                            Boolean             Replaced);


    /// <summary>
    /// Where a Contract Certificate Pool keeps the contracts waiting to be installed.
    /// </summary>
    public interface IContractDataStore
    {

        /// <summary>
        /// Store a contract, replacing whatever the same vehicle had under the same EMAID - except
        /// for what the same contract certificate was signed as for other vehicles, which is kept
        /// (see <see cref="SignedContractData.KeepingSignaturesOf"/>).
        /// </summary>
        /// <param name="ContractData">Signed contract data, with one signature or several.</param>
        /// <returns>
        /// What was stored, or null when the EMAID already belongs to another vehicle. Letting a
        /// second car claim it would take the contract away from the first one. The check belongs
        /// here rather than with the callers, because only the store can make it and act on it
        /// without anything happening in between.
        /// </returns>
        Task<ContractDataStored?> Add(SignedContractData ContractData);

        /// <summary>
        /// Return the contract with the given EMAID, or null.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        Task<SignedContractData?> Get(EMA_Id EMAId);

        /// <summary>
        /// Return every contract in the pool.
        /// </summary>
        Task<IEnumerable<SignedContractData>> GetAll();

        /// <summary>
        /// Return every contract belonging to the given vehicle.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        Task<IEnumerable<SignedContractData>> GetByVehicle(PCID PCID);

        /// <summary>
        /// Return the contract to install when a vehicle expresses no preference, or null.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        Task<SignedContractData?> GetDefault(PCID PCID);

        /// <summary>
        /// Make one of a vehicle's contracts the one to install by default.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <param name="EMAId">One of its contracts.</param>
        /// <returns>False when the vehicle has no such contract.</returns>
        Task<Boolean> SetDefault(PCID PCID, EMA_Id EMAId);

        /// <summary>
        /// Remove the contract with the given EMAID.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        /// <param name="ContractCertificate">
        /// When given, the contract is only removed while it still has this certificate. Whoever
        /// looked at a contract first and decided then must not remove the one that has replaced
        /// it in the meantime.
        /// </param>
        /// <returns>What was removed, or null when there was nothing.</returns>
        Task<SignedContractData?> Remove(EMA_Id EMAId, PnCCertificate? ContractCertificate = null);

        /// <summary>
        /// Remove every contract belonging to the given vehicle.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <returns>What was removed.</returns>
        Task<IEnumerable<SignedContractData>> RemoveByVehicle(PCID PCID);

    }


    /// <summary>
    /// A Contract Certificate Pool that keeps its contracts in memory.
    /// </summary>
    /// <remarks>
    /// The default-contract rules are the specification's, and the second one is easy to get
    /// wrong by being helpful: the first contract stored for a vehicle becomes its default, and
    /// when the default is deleted <b>no new default is chosen</b>. Picking one would mean the
    /// pool silently deciding which contract a car charges under - so instead the manufacturer is
    /// told, and decides.
    /// </remarks>
    public class InMemoryContractDataStore : IContractDataStore
    {

        #region Data

        private readonly ConcurrentDictionary<EMA_Id, SignedContractData> contracts = [];

        /// <summary>
        /// Held by everything that decides what to write from what is already there: whose an
        /// EMAID is, and which of a vehicle's contracts is its default.
        /// </summary>
        private readonly Lock                                             writing   = new ();

        #endregion

        #region Properties

        /// <summary>
        /// How many contracts the pool holds.
        /// </summary>
        public Int32 Count
            => contracts.Count;

        #endregion


        #region Add           (ContractData)

        /// <summary>
        /// Store a contract, replacing whatever the same vehicle had under the same EMAID, except
        /// for the other signatures of the same contract certificate.
        /// </summary>
        /// <param name="ContractData">Signed contract data.</param>
        /// <returns>What was stored, or null when the EMAID already belongs to another vehicle.</returns>
        public Task<ContractDataStored?> Add(SignedContractData ContractData)
        {

            lock (writing)
            {

                contracts.TryGetValue(ContractData.EMAId, out var previous);

                if (previous is not null && previous.PCID != ContractData.PCID)
                    return Task.FromResult<ContractDataStored?>(null);

                // The first contract a vehicle gets is its default. A replacement keeps whatever
                // the one it replaced was.
                var isDefault = previous?.IsDefault
                                    ?? !contracts.Values.Any(contract => contract.PCID == ContractData.PCID);

                var stored    = ContractData.With(IsDefault: isDefault).KeepingSignaturesOf(previous);

                contracts[ContractData.EMAId] = stored;

                return Task.FromResult<ContractDataStored?>(new ContractDataStored(stored, previous is not null));

            }

        }

        #endregion

        #region Get           (EMAId)

        /// <summary>
        /// Return the contract with the given EMAID, or null.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        public Task<SignedContractData?> Get(EMA_Id EMAId)

            => Task.FromResult(
                   contracts.TryGetValue(EMAId, out var contract)
                       ? contract
                       : null
               );

        #endregion

        #region GetAll        ()

        /// <summary>
        /// Return every contract in the pool.
        /// </summary>
        public Task<IEnumerable<SignedContractData>> GetAll()

            => Task.FromResult<IEnumerable<SignedContractData>>(
                   [.. contracts.Values.OrderBy(contract => contract.EMAId.ToString())]
               );

        #endregion

        #region GetByVehicle  (PCID)

        /// <summary>
        /// Return every contract belonging to the given vehicle.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IEnumerable<SignedContractData>> GetByVehicle(PCID PCID)

            => Task.FromResult<IEnumerable<SignedContractData>>(
                   [.. contracts.Values.
                           Where  (contract => contract.PCID == PCID).
                           OrderBy(contract => contract.EMAId.ToString())]
               );

        #endregion

        #region GetDefault    (PCID)

        /// <summary>
        /// Return the contract to install when a vehicle expresses no preference, or null.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<SignedContractData?> GetDefault(PCID PCID)

            => Task.FromResult(
                   contracts.Values.FirstOrDefault(contract => contract.PCID == PCID && contract.IsDefault)
               );

        #endregion

        #region SetDefault    (PCID, EMAId)

        /// <summary>
        /// Make one of a vehicle's contracts the one to install by default.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <param name="EMAId">One of its contracts.</param>
        public Task<Boolean> SetDefault(PCID PCID, EMA_Id EMAId)
        {

            lock (writing)
            {

                if (!contracts.TryGetValue(EMAId, out var contract) || contract.PCID != PCID)
                    return Task.FromResult(false);

                foreach (var other in contracts.Values.Where(other => other.PCID == PCID && other.IsDefault))
                    contracts[other.EMAId] = other.With(IsDefault: false);

                contracts[EMAId] = contract.With(IsDefault: true);

                return Task.FromResult(true);

            }

        }

        #endregion

        #region Remove        (EMAId, ContractCertificate = null)

        /// <summary>
        /// Remove the contract with the given EMAID.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        /// <param name="ContractCertificate">When given, only while the contract still has this certificate.</param>
        /// <remarks>
        /// Removing the default leaves the vehicle without one. That is the specification's rule,
        /// and the manufacturer is notified rather than the pool quietly promoting another.
        /// </remarks>
        public Task<SignedContractData?> Remove(EMA_Id           EMAId,
                                                PnCCertificate?  ContractCertificate   = null)
        {
            lock (writing)
            {

                if (ContractCertificate is not null &&
                    contracts.TryGetValue(EMAId, out var current) &&
                    current.ContractCertificate != ContractCertificate)
                {
                    return Task.FromResult<SignedContractData?>(null);
                }

                return Task.FromResult(
                           contracts.TryRemove(EMAId, out var contract)
                               ? contract
                               : null
                       );
            }
        }

        #endregion

        #region RemoveByVehicle(PCID)

        /// <summary>
        /// Remove every contract belonging to the given vehicle.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IEnumerable<SignedContractData>> RemoveByVehicle(PCID PCID)
        {

            var removed = new List<SignedContractData>();

            lock (writing)
            {
                foreach (var contract in contracts.Values.Where(contract => contract.PCID == PCID).ToArray())
                    if (contracts.TryRemove(contract.EMAId, out var gone))
                        removed.Add(gone);
            }

            return Task.FromResult<IEnumerable<SignedContractData>>(removed);

        }

        #endregion

    }

}
