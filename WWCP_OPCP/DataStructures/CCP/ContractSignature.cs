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
    /// One of the signatures a contract has: the same contract certificate, signed for the vehicles
    /// that trust one V2G root and speak one generation of ISO 15118.
    /// </summary>
    /// <param name="SignedContractDataXML">What the contract provisioning service signed, byte for byte.</param>
    /// <param name="XSDMsgDefNamespace">The ISO 15118 generation.</param>
    /// <param name="CpsV2GRootCertificateFingerprint">The V2G root the signing service anchors to.</param>
    /// <param name="Metadata">Whatever the operator wanted carried along with this one.</param>
    public sealed record ContractSignature(Byte[]               SignedContractDataXML,
                                           XSD_MsgDefNamespace  XSDMsgDefNamespace,
                                           String?              CpsV2GRootCertificateFingerprint   = null,
                                           String?              Metadata                           = null)
    {

        /// <summary>
        /// Whether this signature is for the same vehicles as the given one, so that only one of
        /// them is needed.
        /// </summary>
        /// <param name="Other">Another signature of the same contract.</param>
        public Boolean IsForTheSameVehiclesAs(ContractSignature Other)

            => XSDMsgDefNamespace.IsSameGenerationAs(Other.XSDMsgDefNamespace) &&
               IsUnder(Other.CpsV2GRootCertificateFingerprint);

        /// <summary>
        /// Whether the signing service anchors to the given V2G root.
        /// </summary>
        /// <param name="Fingerprint">The SHA-256 fingerprint of a V2G root, in either case.</param>
        public Boolean IsUnder(String? Fingerprint)

            => String.Equals(CpsV2GRootCertificateFingerprint ?? "",
                             Fingerprint                      ?? "",
                             StringComparison.OrdinalIgnoreCase);

    }

}
