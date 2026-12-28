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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace cloud.charging.open.protocols.opcp.Tests.HTTP
{

    /// <summary>
    /// Where a webhook service refuses to send anything.
    ///
    /// The one service of this suite that is configured the way an operator would run it: the
    /// shared ecosystem allows plain HTTP to the loopback address, because its partners live there.
    /// </summary>
    [TestFixture]
    public class WebhookTargetTests
    {

        #region Setup

        private HTTPServer          httpServer    = null!;
        private Webhook_HTTPAPI     webhookAPI    = null!;
        private Webhook_HTTPClient  partner       = null!;

        [OneTimeSetUp]
        public async Task Start()
        {

            httpServer  = await HTTPServer.StartNew();

            var baseURL = URL.Parse($"http://127.0.0.1:{httpServer.TCPPort}");
            var issuer  = new TestTokenIssuer(baseURL);

            webhookAPI  = new Webhook_HTTPAPI(httpServer, AccessTokenValidator: issuer);

            partner     = new Webhook_HTTPClient(
                              baseURL,
                              new StaticAccessTokenProvider(
                                  issuer.IssueToken([ OPCPRole.OEM ], [ WMI.Parse("ECD") ], ClientName: "oem-backend").AccessToken
                              )
                          );

        }

        [OneTimeTearDown]
        public async Task Stop()
        {

            partner?.Dispose();

            if (httpServer is not null)
                await httpServer.Stop();

        }

        [SetUp]
        public async Task ForgetEndpoints()
        {
            foreach (var endpoint in await webhookAPI.Endpoints.GetAll())
                await webhookAPI.Endpoints.Remove(endpoint.Id);
        }

        #endregion


        #region An_endpoint_inside_the_operators_network_is_refused(Target)

        [TestCase("http://partner.example.com/hook")]
        [TestCase("https://127.0.0.1/hook")]
        [TestCase("https://localhost/hook")]
        [TestCase("https://backend.localhost/hook")]
        [TestCase("https://10.1.2.3/hook")]
        [TestCase("https://192.168.1.1:8443/hook")]
        [TestCase("https://169.254.169.254/latest/meta-data")]
        [TestCase("https://[::1]/hook")]
        [TestCase("https://[fd00::1]/hook")]
        [TestCase("https://[::ffff:10.1.2.3]/hook")]
        public async Task An_endpoint_inside_the_operators_network_is_refused(String Target)
        {

            var response = await partner.CreateEndpoint(URL.Parse(Target), [ WebhookEventType.ContractCreated ]);

            Assert.Multiple(async () => {
                Assert.That(response.HTTPStatusCode,              Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That(response.Error?.FirstMessage,         Does.StartWith("url :"));
                Assert.That(await webhookAPI.Endpoints.GetAll(),  Is.Empty);
            });

        }

        #endregion

        #region An_endpoint_cannot_be_moved_there_afterwards()

        [Test]
        public async Task An_endpoint_cannot_be_moved_there_afterwards()
        {

            var created = await partner.CreateEndpoint(URL.Parse("https://partner.example.com/hook"),
                                                       [ WebhookEventType.ContractCreated ]);

            Assert.That(created.IsSuccess,  Is.True, created.Error?.ToString());

            var moved   = await partner.UpdateEndpoint(
                                    created.Data!.Id,
                                    new WebhookEndpoint(URL.Parse("https://10.1.2.3/hook"), [ WebhookEventType.ContractCreated ])
                                );

            Assert.Multiple(async () => {
                Assert.That(moved.HTTPStatusCode,                                     Is.EqualTo(HTTPStatusCode.BadRequest));
                Assert.That((await webhookAPI.Endpoints.Get(created.Data.Id))?.URL,   Is.EqualTo(created.Data.URL));
            });

        }

        #endregion

        #region Nothing_is_delivered_there_however_the_endpoint_got_registered()

        /// <summary>
        /// An endpoint from before this rule, or from a store somebody else writes to. It is
        /// refused once and not retried, since it is not the partner that is failing.
        /// </summary>
        [Test]
        public async Task Nothing_is_delivered_there_however_the_endpoint_got_registered()
        {

            await webhookAPI.Endpoints.Add(
                      new WebhookEndpoint(URL.Parse("https://127.0.0.1/hook"),
                                          [ WebhookEventType.ContractCreated ],
                                          WMIs: [ WMI.Parse("ECD") ])
                  );

            var deliveries = await webhookAPI.Delivery.Publish(
                                       WebhookEvent.ForContract(WebhookEventType.ContractCreated,
                                                                EMA_Id.Parse("DEECD123456789"),
                                                                PCID.  Parse("ECD12345671234567"))
                                   );

            Assert.That(deliveries,  Has.Exactly(1).Items);

            Assert.Multiple(() => {
                Assert.That(deliveries.First().Delivered,  Is.False);
                Assert.That(deliveries.First().Attempts,   Is.EqualTo(1));
                Assert.That(deliveries.First().Error,      Does.Contain("not an address on the internet"));
            });

        }

        #endregion

        #region A_name_that_leads_inside_is_refused()

        /// <summary>
        /// The URL is unremarkable and passes registration. Only looking the name up says where
        /// it leads, and the partner decides what the answer is.
        /// </summary>
        [Test]
        public async Task A_name_that_leads_inside_is_refused()
        {

            var url      = URL.Parse("https://partner.example.com/hook");
            var service  = new WebhookDeliveryService(
                               DNSClient: new StubDNSClient(IPv4Address.Parse("10.1.2.3"), IPv4Address.Parse("169.254.169.254"))
                           );

            await service.Endpoints.Add(
                      new WebhookEndpoint(url,
                                          [ WebhookEventType.ContractCreated ],
                                          WMIs: [ WMI.Parse("ECD") ])
                  );

            var deliveries = await service.Publish(
                                       WebhookEvent.ForContract(WebhookEventType.ContractCreated,
                                                                EMA_Id.Parse("DEECD123456789"),
                                                                PCID.  Parse("ECD12345671234567"))
                                   );

            Assert.That(deliveries,  Has.Exactly(1).Items);

            Assert.Multiple(() => {
                Assert.That(WebhookTarget.IsAcceptable(url, out _),  Is.True, "Nothing about the URL itself is wrong.");
                Assert.That(deliveries.First().Delivered,            Is.False);
                Assert.That(deliveries.First().Attempts,             Is.EqualTo(1));
                Assert.That(deliveries.First().Error,                Does.Contain("does not lead to an address on the internet"));
            });

        }

        #endregion

        #region The_connection_goes_to_the_very_address_that_was_checked()

        /// <summary>
        /// The client is handed the address and not the name, so there is no second lookup that
        /// could answer differently - while the certificate still has to be for the name.
        /// </summary>
        [Test]
        public async Task The_connection_goes_to_the_very_address_that_was_checked()
        {

            var dns           = new StubDNSClient(IPv4Address.Parse("10.1.2.3"), IPv4Address.Parse("8.8.8.8"));

            using var client  = await WebhookTarget.Connect(URL.Parse("https://partner.example.com:8443/hook"), dns);

            Assert.Multiple(() => {
                Assert.That(client.RemoteIPAddress?.ToString(),  Is.EqualTo("8.8.8.8"));
                Assert.That(client.RemotePort,                   Is.EqualTo(IPPort.Parse(8443)));
                Assert.That(client.TLSHostname,                  Is.EqualTo("partner.example.com"));
                Assert.That(client.EnforceTLS,                   Is.True);
                Assert.That(client.RemoteCertificateValidator,   Is.Null, "The platform's own validation applies.");
            });

        }

        #endregion


        #region (class) StubDNSClient

        /// <summary>
        /// Answers every question with the same IPv4 addresses, without a network.
        /// </summary>
        private sealed class StubDNSClient(params IPv4Address[] Addresses) : IDNSClient
        {

            public Task<DNSInfo> Query(DomainName                           DomainName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)

                => Query(DNSServiceName.Parse(DomainName.FullName),
                         ResourceRecordTypes,
                         Timeout,
                         RecursionDesired,
                         ForceUpdate,
                         CancellationToken);

            public Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)

                => Task.FromResult(
                       new DNSInfo(
                           new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(53)),
                           QueryId:                0,
                           IsAuthoritativeAnswer:  true,
                           IsTruncated:            false,
                           RecursionDesired:       true,
                           RecursionAvailable:     true,
                           ResponseCode:           DNSResponseCodes.NoError,
                           Answers:                [.. Addresses.Select(address => new A(DNSServiceName,
                                                                                         DNSQueryClasses.IN,
                                                                                         TimeSpan.FromMinutes(1),
                                                                                         address))],
                           Authorities:            [],
                           AdditionalRecords:      [],
                           IsValid:                true,
                           IsTimeout:              false,
                           Timeout:                TimeSpan.FromSeconds(5),
                           Runtime:                TimeSpan.Zero
                       )
                   );

            public void Dispose()
            { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => nameof(StubDNSClient);

        }

        #endregion

    }

}
