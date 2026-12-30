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

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace cloud.charging.open.protocols.opcp
{

    /// <summary>
    /// Why a contract was not signed with one of the signing certificates of a service.
    /// </summary>
    public enum SkippedSignerReason
    {

        /// <summary>
        /// The certificate is no longer valid, or that of an authority above it is not. It has to be
        /// replaced.
        /// </summary>
        Expired,

        /// <summary>
        /// The certificate is not valid yet, or that of an authority above it is not.
        /// </summary>
        NotYetValid,

        /// <summary>
        /// The certificate has been revoked, or that of an authority above it has been.
        /// </summary>
        Revoked,

        /// <summary>
        /// The certificate is not that of a certificate provisioning service (DC=CPS).
        /// </summary>
        NotAProvisioningService,

        /// <summary>
        /// The certificate cannot sign this contract, although it is for the same generation of
        /// ISO 15118. It may be too large for a message to a vehicle, for example. One for the other
        /// generation is not reported: in a service that has roots for both, that is as it should be.
        /// </summary>
        UnsuitableForThisContract

    }


    /// <summary>
    /// A signing certificate that a contract was not signed with, although the operator asked for
    /// its V2G root, or for none in particular.
    /// </summary>
    /// <param name="Certificate">The signing certificate.</param>
    /// <param name="V2GRoot">The V2G root it anchors to. Vehicles that know only this one may get no contract.</param>
    /// <param name="EMAId">The contract.</param>
    /// <param name="Reason">Why it was skipped.</param>
    /// <param name="Description">The same for people to read.</param>
    /// <remarks>
    /// This has the certificates only, and not the <see cref="IssuedCertificate"/> with its private
    /// key: whoever listens is going to log it.
    /// </remarks>
    public sealed record SkippedSigner(PnCCertificate       Certificate,
                                       PnCCertificate       V2GRoot,
                                       EMA_Id               EMAId,
                                       SkippedSignerReason  Reason,
                                       String               Description);


    /// <summary>
    /// A signing certificate that a contract was signed with, although nobody could tell whether it or
    /// an authority above it has been revoked.
    /// </summary>
    /// <param name="Certificate">The signing certificate.</param>
    /// <param name="V2GRoot">The V2G root it anchors to.</param>
    /// <param name="EMAId">The contract.</param>
    /// <param name="Unchecked">The certificate nobody knows about: the signing one, or that of an authority above it.</param>
    /// <param name="Description">Why nobody could tell, for people to read.</param>
    public sealed record UncheckedSigner(PnCCertificate  Certificate,
                                         PnCCertificate  V2GRoot,
                                         EMA_Id          EMAId,
                                         PnCCertificate  Unchecked,
                                         String          Description);

}
