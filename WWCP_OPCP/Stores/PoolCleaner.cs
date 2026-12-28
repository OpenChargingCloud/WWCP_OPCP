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

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// A pool that can be rid of what is no longer good.
    /// </summary>
    public interface ICleanablePool
    {

        /// <summary>
        /// Remove what has expired and, where the pool can find out, what has been revoked.
        /// </summary>
        /// <param name="Timestamp">The moment to judge by, or now.</param>
        /// <param name="CancellationToken">An optional token to cancel the cleaning.</param>
        /// <returns>How many entries were removed.</returns>
        Task<UInt32> CleanUp(DateTimeOffset?    Timestamp           = null,
                             CancellationToken  CancellationToken   = default);

    }


    /// <summary>
    /// Cleans the pools of an ecosystem regularly, as the specification asks for all three of them.
    /// </summary>
    /// <remarks>
    /// Nothing runs before <see cref="Start"/>. Each pool announces what it removes just as if
    /// somebody had deleted it, so whoever listens to a pool hears about this as well.
    /// </remarks>
    public sealed class PoolCleaner : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// How often the pools are cleaned, unless a deployment says otherwise.
        /// </summary>
        public static readonly TimeSpan             DefaultInterval  = TimeSpan.FromHours(1);

        private readonly       ICleanablePool[]          pools;
        private readonly       CancellationTokenSource   stopping    = new ();
        private readonly       Lock                      starting    = new ();
        private                Task?                     running;

        #endregion

        #region Properties

        /// <summary>
        /// How often the pools are cleaned.
        /// </summary>
        public TimeSpan  Interval    { get; }

        #endregion

        #region Events

        /// <summary>
        /// A pool could not be cleaned. The others still are, and this one is tried again.
        /// </summary>
        public event Action<ICleanablePool, Exception>?  OnError;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new cleaner.
        /// </summary>
        /// <param name="Pools">The pools, in the order they are to be cleaned.</param>
        /// <param name="Interval">How often.</param>
        public PoolCleaner(IEnumerable<ICleanablePool>  Pools,
                           TimeSpan?                    Interval   = null)
        {

            this.pools     = [.. Pools];
            this.Interval  = Interval ?? DefaultInterval;

            if (this.Interval <= TimeSpan.Zero)
                throw new ArgumentException("The interval has to be positive!", nameof(Interval));

        }

        #endregion


        #region Start()

        /// <summary>
        /// Clean the pools now, and from now on regularly.
        /// </summary>
        public void Start()
        {
            lock (starting)
            {
                ObjectDisposedException.ThrowIf(stopping.IsCancellationRequested, this);
                running ??= Task.Run(Run);
            }
        }

        #endregion

        #region CleanUp(Timestamp = null, CancellationToken = default)

        /// <summary>
        /// Clean every pool once.
        /// </summary>
        /// <param name="Timestamp">The moment to judge by, or now.</param>
        /// <param name="CancellationToken">An optional token to cancel the cleaning.</param>
        /// <returns>How many entries were removed from all of them.</returns>
        public async Task<UInt32> CleanUp(DateTimeOffset?    Timestamp           = null,
                                          CancellationToken  CancellationToken   = default)
        {

            var removed = 0U;

            foreach (var pool in pools)
            {
                try
                {
                    removed += await pool.CleanUp(Timestamp, CancellationToken);
                }
                catch (Exception e) when (!CancellationToken.IsCancellationRequested)
                {
                    OnError?.Invoke(pool, e);
                }
            }

            return removed;

        }

        #endregion


        #region (private) Run()

        private async Task Run()
        {

            using var timer = new PeriodicTimer(Interval);

            try
            {
                do
                {
                    await CleanUp(CancellationToken: stopping.Token);
                }
                while (await timer.WaitForNextTickAsync(stopping.Token));
            }
            catch (OperationCanceledException)
            { }

        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop cleaning, and wait for a cleaning that is under way.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            Task? current;

            lock (starting)
            {
                stopping.Cancel();
                current = running;
            }

            if (current is not null)
                await current;

        }

        #endregion

    }

}
