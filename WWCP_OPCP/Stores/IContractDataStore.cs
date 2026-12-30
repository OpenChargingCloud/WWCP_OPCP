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
    /// Whether it took the place of another one: of a contract for the same generation of ISO 15118,
    /// or of itself with a signature more or less. The first contract for the other generation under
    /// an EMAID replaces nothing.
    /// </param>
    public sealed record ContractDataStored(SignedContractData  Contract,
                                            Boolean             Replaced);


    /// <summary>
    /// What happened when a contract was removed.
    /// </summary>
    /// <param name="Contract">The contract that is gone.</param>
    /// <param name="LostDefault">
    /// Whether its vehicle has no default any more. That is not so while the pool still has the
    /// contract for the other generation of ISO 15118 under the same EMAID.
    /// </param>
    public sealed record ContractDataRemoved(SignedContractData  Contract,
                                             Boolean             LostDefault);


    /// <summary>
    /// Where a Contract Certificate Pool keeps the contracts waiting to be installed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The generations of ISO 15118 need contract certificates on different curves, so a car that
    /// speaks both needs two of them. Both can be under one EMAID: there is at most one contract
    /// for each generation.
    /// </para>
    /// <para>
    /// Which contract is the default of a vehicle is a matter of its EMAID, and is so for both.
    /// </para>
    /// </remarks>
    public interface IContractDataStore
    {

        /// <summary>
        /// Store a contract, replacing what the same vehicle had under the same EMAID for the same
        /// generation of ISO 15118 (see <see cref="SignedContractData.SharesGenerationWith"/>) - except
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
        /// Return the contracts with the given EMAID: none, one, or one for each generation of
        /// ISO 15118, that for ISO 15118-2 first.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        Task<IReadOnlyList<SignedContractData>> Get(EMA_Id EMAId);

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
        /// Return the contracts to install when a vehicle expresses no preference: none, one, or one
        /// for each generation of ISO 15118.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        Task<IReadOnlyList<SignedContractData>> GetDefault(PCID PCID);

        /// <summary>
        /// Make one of a vehicle's contracts the one to install by default, for whatever generation
        /// of ISO 15118 the vehicle asks in.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <param name="EMAId">One of its contracts.</param>
        /// <returns>False when the vehicle has no such contract.</returns>
        Task<Boolean> SetDefault(PCID PCID, EMA_Id EMAId);

        /// <summary>
        /// Remove a contract, and leave the one for the other generation of ISO 15118 alone.
        /// </summary>
        /// <param name="Contract">
        /// A contract. It is only removed while the pool still has it with this contract certificate:
        /// whoever looked at a contract first and decided then must not remove the one that has
        /// replaced it in the meantime.
        /// </param>
        /// <returns>What was removed, or null when it was not there any more.</returns>
        Task<ContractDataRemoved?> Remove(SignedContractData Contract);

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

        /// <summary>
        /// The contracts under each EMAID, never none. All of them belong to the same vehicle, and
        /// all or none of them are its default.
        /// </summary>
        private readonly ConcurrentDictionary<EMA_Id, IReadOnlyList<SignedContractData>> contracts = [];

        /// <summary>
        /// Held by everything that decides what to write from what is already there: whose an
        /// EMAID is, and which of a vehicle's contracts is its default.
        /// </summary>
        private readonly Lock                                                            writing   = new ();

        #endregion

        #region Properties

        /// <summary>
        /// How many contracts the pool holds.
        /// </summary>
        public Int32 Count
            => contracts.Values.Sum(held => held.Count);

        #endregion


        #region (private) AllContracts

        /// <summary>
        /// Every contract, by EMAID, and that for ISO 15118-2 first.
        /// </summary>
        private IEnumerable<SignedContractData> AllContracts

            => contracts.
                   OrderBy   (held => held.Key.ToString()).
                   SelectMany(held => held.Value);

        #endregion


        #region Add           (ContractData)

        /// <summary>
        /// Store a contract, replacing what the same vehicle had under the same EMAID for the same
        /// generation of ISO 15118, except for the other signatures of the same contract certificate.
        /// </summary>
        /// <param name="ContractData">Signed contract data.</param>
        /// <returns>What was stored, or null when the EMAID already belongs to another vehicle.</returns>
        public Task<ContractDataStored?> Add(SignedContractData ContractData)
        {

            lock (writing)
            {

                var held      = contracts.GetValueOrDefault(ContractData.EMAId, []);

                if (held.Any(contract => contract.PCID != ContractData.PCID))
                    return Task.FromResult<ContractDataStored?>(null);

                // The first contract a vehicle gets is its default. Whatever comes under the same
                // EMAID later is what that one was.
                var isDefault = held.Count > 0
                                    ? held[0].IsDefault
                                    : !contracts.Values.Any(others => others[0].PCID == ContractData.PCID);

                var itself    = held.FirstOrDefault(contract => IsSameContract(contract, ContractData));
                var stored    = ContractData.With(IsDefault: isDefault).KeepingSignaturesOf(itself);

                var kept      = held.Where(contract => !IsSameContract(contract, stored) &&
                                                       !contract.SharesGenerationWith(stored)).
                                     ToArray();

                contracts[ContractData.EMAId] = [.. kept.Append(stored).
                                                         OrderBy(contract => contract.XSDMsgDefNamespace.IsISO15118_2 ? 0 : 1)];

                return Task.FromResult<ContractDataStored?>(new ContractDataStored(stored, kept.Length < held.Count));

            }

        }

        #endregion

        #region (private, static) IsSameContract(Contract1, Contract2)

        /// <summary>
        /// Whether both are about the same contract certificate. That is what makes a contract, and
        /// its signatures do not. Without a certificate, there is only the generation to go by.
        /// </summary>
        private static Boolean IsSameContract(SignedContractData  Contract1,
                                              SignedContractData  Contract2)

            => Contract1.ContractCertificate == Contract2.ContractCertificate &&
               (Contract1.ContractCertificate is not null || Contract1.SharesGenerationWith(Contract2));

        #endregion

        #region Get           (EMAId)

        /// <summary>
        /// Return the contracts with the given EMAID: none, one, or one for each generation of
        /// ISO 15118, that for ISO 15118-2 first.
        /// </summary>
        /// <param name="EMAId">A contract.</param>
        public Task<IReadOnlyList<SignedContractData>> Get(EMA_Id EMAId)

            => Task.FromResult(contracts.GetValueOrDefault(EMAId, []));

        #endregion

        #region GetAll        ()

        /// <summary>
        /// Return every contract in the pool.
        /// </summary>
        public Task<IEnumerable<SignedContractData>> GetAll()

            => Task.FromResult<IEnumerable<SignedContractData>>(
                   [.. AllContracts]
               );

        #endregion

        #region GetByVehicle  (PCID)

        /// <summary>
        /// Return every contract belonging to the given vehicle.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IEnumerable<SignedContractData>> GetByVehicle(PCID PCID)

            => Task.FromResult<IEnumerable<SignedContractData>>(
                   [.. AllContracts.Where(contract => contract.PCID == PCID)]
               );

        #endregion

        #region GetDefault    (PCID)

        /// <summary>
        /// Return the contracts to install when a vehicle expresses no preference: none, one, or one
        /// for each generation of ISO 15118.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        public Task<IReadOnlyList<SignedContractData>> GetDefault(PCID PCID)

            => Task.FromResult(
                   contracts.Values.FirstOrDefault(held => held[0].PCID == PCID && held[0].IsDefault) ?? []
               );

        #endregion

        #region SetDefault    (PCID, EMAId)

        /// <summary>
        /// Make one of a vehicle's contracts the one to install by default, for whatever generation
        /// of ISO 15118 the vehicle asks in.
        /// </summary>
        /// <param name="PCID">A vehicle.</param>
        /// <param name="EMAId">One of its contracts.</param>
        public Task<Boolean> SetDefault(PCID PCID, EMA_Id EMAId)
        {

            lock (writing)
            {

                if (!contracts.TryGetValue(EMAId, out var chosen) || chosen[0].PCID != PCID)
                    return Task.FromResult(false);

                foreach (var (emaId, held) in contracts.Where(entry => entry.Value[0].PCID == PCID).ToArray())
                    contracts[emaId] = [.. held.Select(contract => contract.With(IsDefault: emaId == EMAId))];

                return Task.FromResult(true);

            }

        }

        #endregion

        #region Remove        (Contract)

        /// <summary>
        /// Remove a contract, and leave the one for the other generation of ISO 15118 alone.
        /// </summary>
        /// <param name="Contract">A contract, which is only removed while it still has this contract certificate.</param>
        /// <remarks>
        /// Removing the default leaves the vehicle without one. That is the specification's rule,
        /// and the manufacturer is notified rather than the pool quietly promoting another.
        /// </remarks>
        public Task<ContractDataRemoved?> Remove(SignedContractData Contract)
        {
            lock (writing)
            {

                var held  = contracts.GetValueOrDefault(Contract.EMAId, []);
                var gone  = held.FirstOrDefault(contract => IsSameContract(contract, Contract));

                if (gone is null)
                    return Task.FromResult<ContractDataRemoved?>(null);

                if (held.Count == 1)
                    contracts.TryRemove(Contract.EMAId, out _);
                else
                    contracts[Contract.EMAId] = [.. held.Where(contract => !ReferenceEquals(contract, gone))];

                return Task.FromResult<ContractDataRemoved?>(new ContractDataRemoved(gone, gone.IsDefault && held.Count == 1));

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
                foreach (var held in contracts.Values.Where(held => held[0].PCID == PCID).ToArray())
                    if (contracts.TryRemove(held[0].EMAId, out var gone))
                        removed.AddRange(gone);
            }

            return Task.FromResult<IEnumerable<SignedContractData>>(removed);

        }

        #endregion

    }

}
