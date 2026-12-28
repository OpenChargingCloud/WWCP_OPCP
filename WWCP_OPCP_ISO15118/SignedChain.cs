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

namespace cloud.charging.open.protocols.opcp.ISO15118
{

    /// <summary>
    /// What OPCP calls contract data, out of what ISO 15118 has.
    /// </summary>
    internal static class SignedChain
    {

        /// <summary>
        /// Contract data out of a certificate chain whose authorities are listed from the contract
        /// upwards. OPCP counts them the other way round: number one is the one below the root.
        /// </summary>
        internal static ContractData ContractDataFrom(PnCCertificate               Certificate,
                                                      IEnumerable<PnCCertificate>  SubCAs,
                                                      Byte[]                       EncryptedPrivateKey,
                                                      Byte[]                       DHPublicKey,
                                                      EMA_Id?                      EMAId)

            => SubCAs.ToArray() switch {
                   [ var only ]                 => new (Certificate, only,   EncryptedPrivateKey, DHPublicKey, null,   EMAId),
                   [ var issuer, var above ]    => new (Certificate, above,  EncryptedPrivateKey, DHPublicKey, issuer, EMAId),
                   var other                    => throw new FormatException($"There are {other.Length} certification authorities above '{Certificate.CommonName}', and not one or two!")
               };

    }

}
