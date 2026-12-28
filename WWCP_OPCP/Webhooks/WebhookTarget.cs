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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// A webhook endpoint is somewhere this service will not send anything.
    /// </summary>
    /// <param name="Message">Why not.</param>
    public sealed class WebhookTargetException(String Message) : Exception(Message);


    /// <summary>
    /// Decides where events may be sent.
    ///
    /// The URL of an endpoint is chosen by a partner, and this service is the one that connects to
    /// it - from inside the operator's network. Taken at its word, a partner could have it send
    /// requests to a database, an administration interface or a cloud provider's metadata service.
    /// So events go over HTTPS, and only to addresses on the internet.
    /// </summary>
    /// <remarks>
    /// This is checked twice. When an endpoint is registered, what the URL itself says is enough
    /// for a clear refusal. But a host name says nothing about where it leads, and can lead
    /// somewhere else tomorrow - so every delivery looks it up, checks what came back, and
    /// connects to exactly the address that was checked. Checking the name and then letting the
    /// HTTP client look it up again would leave a gap in which the answer can change.
    /// </remarks>
    public static class WebhookTarget
    {

        #region (static) IsAcceptable(URL, out ErrorResponse)

        /// <summary>
        /// Whether an endpoint may be registered at the given URL, as far as the URL itself says.
        /// </summary>
        /// <param name="URL">The URL of a webhook endpoint.</param>
        /// <param name="ErrorResponse">Why not.</param>
        public static Boolean IsAcceptable(URL                               URL,
                                           [NotNullWhen(false)] out String?  ErrorResponse)
        {

            ErrorResponse = null;

            if (URL.Scheme != URIScheme.https)
            {
                ErrorResponse = "url : webhook endpoints have to use HTTPS!";
                return false;
            }

            // An address, or a name that always means this very host. Nothing is looked up here.
            if (NameResolution.TryLiteral(URL.Host.ToString(), out var addresses) &&
               !addresses.All(PublicAddresses.IsPublic))
            {
                ErrorResponse = $"url : '{URL.Host}' is not an address on the internet!";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) Connect     (URL, DNSClient, Attempt = 1, CancellationToken = default)

        /// <summary>
        /// Return an HTTP client for the given endpoint, bound to an address that was checked.
        /// </summary>
        /// <param name="URL">The URL of a webhook endpoint.</param>
        /// <param name="DNSClient">The DNS client to look up its host name with.</param>
        /// <param name="Attempt">Which attempt this is. A host with several addresses gets a different one each time.</param>
        /// <param name="CancellationToken">An optional token to cancel the lookup.</param>
        /// <exception cref="WebhookTargetException">Nothing may be sent there.</exception>
        internal static async Task<HTTPClient> Connect(URL                URL,
                                                       IDNSClient         DNSClient,
                                                       Int32              Attempt             = 1,
                                                       CancellationToken  CancellationToken   = default)
        {

            var address = await Resolve(URL, DNSClient, Attempt, CancellationToken).ConfigureAwait(false);

            return new HTTPClient(
                       IPAddress.FromDotNet(address),
                       URL.Port ?? IPPort.HTTPS,

                       // The certificate has to be for the name the partner registered.
                       TLSHostname:  URL.Host.ToString(),
                       EnforceTLS:   true
                   );

        }

        #endregion

        #region (static) Resolve     (URL, DNSClient, Attempt = 1, CancellationToken = default)

        /// <summary>
        /// Look up where the given endpoint is, and return an address events may be sent to.
        /// </summary>
        /// <param name="URL">The URL of a webhook endpoint.</param>
        /// <param name="DNSClient">The DNS client to look up its host name with.</param>
        /// <param name="Attempt">Which attempt this is. A host with several addresses gets a different one each time.</param>
        /// <param name="CancellationToken">An optional token to cancel the lookup.</param>
        /// <exception cref="WebhookTargetException">Nothing may be sent there.</exception>
        internal static async Task<System.Net.IPAddress> Resolve(URL                URL,
                                                                 IDNSClient         DNSClient,
                                                                 Int32              Attempt             = 1,
                                                                 CancellationToken  CancellationToken   = default)
        {

            if (!IsAcceptable(URL, out var errorResponse))
                throw new WebhookTargetException(errorResponse);

            var addresses  = await NameResolution.ResolveAsync(URL.Host.ToString(), DNSClient, CancellationToken).ConfigureAwait(false);

            // IPv4 first: a retry may be an hour away, and a host whose IPv6 address does not
            // work is more common than one whose IPv4 address does not.
            var reachable  = addresses.Where  (PublicAddresses.IsPublic).
                                       OrderBy(address => address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 0 : 1).
                                       ToArray();

            if (reachable.Length == 0)
                throw new WebhookTargetException($"url : '{URL.Host}' does not lead to an address on the internet!");

            return reachable[(Attempt - 1) % reachable.Length];

        }

        #endregion

    }

}
