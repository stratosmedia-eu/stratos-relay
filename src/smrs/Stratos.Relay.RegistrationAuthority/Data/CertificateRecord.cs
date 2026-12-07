// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.RegistrationAuthority.Data;

/// <summary>An issued certificate as the authority stores it.</summary>
/// <param name="Serial">The serial number.</param>
/// <param name="ServerId">The server ID.</param>
/// <param name="PublicKey">The certified key.</param>
/// <param name="NotBeforeMs">Start of the validity.</param>
/// <param name="NotAfterMs">End of the validity.</param>
/// <param name="Certificate">The certificate's text form.</param>
/// <param name="RevokedAtMs">When it was revoked, or <c>null</c>.</param>
/// <param name="RenewedTo">The successor's serial, or <c>null</c>.</param>
internal sealed record CertificateRecord(byte[] Serial, Guid ServerId, byte[] PublicKey, long NotBeforeMs, long NotAfterMs, string Certificate, long? RevokedAtMs, byte[]? RenewedTo);
