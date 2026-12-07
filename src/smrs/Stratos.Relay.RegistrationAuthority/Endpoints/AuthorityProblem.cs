// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Text.Json.Serialization;

namespace Stratos.Relay.RegistrationAuthority.Endpoints;

/// <summary>An RFC 9457 problem answer of the authority.</summary>
/// <param name="Type">The problem type URI.</param>
/// <param name="Title">A short title.</param>
/// <param name="Status">The HTTP status.</param>
/// <param name="Code">The stable error code (<c>authority.*</c>).</param>
internal sealed record AuthorityProblem(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("status")] int Status,
    [property: JsonPropertyName("code")] string Code);

/// <summary>Source-generated JSON for <see cref="AuthorityProblem"/> (D-43).</summary>
[JsonSerializable(typeof(AuthorityProblem))]
internal sealed partial class AuthorityProblemJsonContext : JsonSerializerContext;
