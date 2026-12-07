// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Stratos.Core.Results;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority.Registration;

namespace Stratos.Relay.RegistrationAuthority.Endpoints;

/// <summary>
/// The authority's HTTP API (PROTOCOL.md section 13.5). Plain request delegates (no reflection binding, D-43); bodies are JSON of
/// at most 4 KB, read with the protocol package's source-generated context. The request routes are rate-limited per address.
/// </summary>
internal static class AuthorityEndpoints
{
    /// <summary>The name of the per-address rate-limit policy.</summary>
    public const string RequestPolicy = "authority-requests";

    /// <summary>The name of the wider per-address flood guard of renewals (their limit is per server, after the signatures).</summary>
    public const string RenewalPolicy = "authority-renewals";

    private const int MaxBodyBytes = 4096;

    /// <summary>Maps the API.</summary>
    /// <param name="app">The host.</param>
    /// <returns><paramref name="app"/>, for chaining.</returns>
    public static WebApplication MapAuthority(this WebApplication app)
    {
        app.MapPost("/authority/v1/registrations", RequestRegistrationAsync).RequireRateLimiting(RequestPolicy);
        app.MapPost("/authority/v1/registrations/{requestId}/confirm", ConfirmRegistrationAsync).RequireRateLimiting(RequestPolicy);
        app.MapPost("/authority/v1/renewals", RenewAsync).RequireRateLimiting(RenewalPolicy);
        app.MapPost("/authority/v1/revocations", RequestRevocationAsync).RequireRateLimiting(RequestPolicy);
        app.MapPost("/authority/v1/revocations/{requestId}/confirm", ConfirmRevocationAsync).RequireRateLimiting(RequestPolicy);
        app.MapGet("/authority/v1/revocations", GetRevocationsAsync);
        app.MapGet("/authority/v1/federation", GetFederationAsync);
        return app;
    }

    private static async Task RequestRegistrationAsync(HttpContext context)
    {
        if (await ReadAsync(context, AuthorityJsonContext.Default.AuthorityRegistrationRequest) is not { } request)
        {
            return;
        }

        var result = await Service(context).RequestRegistrationAsync(request, context.RequestAborted);
        await AcceptedAsync(context, result);
    }

    private static async Task ConfirmRegistrationAsync(HttpContext context)
    {
        if (!TryGetRequestId(context, out var requestId))
        {
            await ProblemAsync(context, AuthorityErrors.CodeRefused);
            return;
        }

        if (await ReadAsync(context, AuthorityJsonContext.Default.AuthorityCodeConfirmation) is not { } confirmation)
        {
            return;
        }

        var result = await Service(context).ConfirmRegistrationAsync(requestId, confirmation.Code, context.RequestAborted);
        await CertificateAsync(context, result);
    }

    private static async Task RenewAsync(HttpContext context)
    {
        if (await ReadAsync(context, AuthorityJsonContext.Default.AuthorityRenewalRequest) is not { } request)
        {
            return;
        }

        var result = await Service(context).RenewAsync(request, context.RequestAborted);
        await CertificateAsync(context, result);
    }

    private static async Task RequestRevocationAsync(HttpContext context)
    {
        if (await ReadAsync(context, AuthorityJsonContext.Default.AuthorityRevocationRequest) is not { } request)
        {
            return;
        }

        var result = await Service(context).RequestRevocationAsync(request, context.RequestAborted);
        await AcceptedAsync(context, result);
    }

    private static async Task ConfirmRevocationAsync(HttpContext context)
    {
        if (!TryGetRequestId(context, out var requestId))
        {
            await ProblemAsync(context, AuthorityErrors.CodeRefused);
            return;
        }

        if (await ReadAsync(context, AuthorityJsonContext.Default.AuthorityCodeConfirmation) is not { } confirmation)
        {
            return;
        }

        var result = await Service(context).ConfirmRevocationAsync(requestId, confirmation.Code, context.RequestAborted);
        if (result.IsFailure)
        {
            await ProblemAsync(context, result.Error);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    private static async Task GetRevocationsAsync(HttpContext context)
    {
        await WriteBytesAsync(context, await Service(context).GetRevocationJsonAsync(context.RequestAborted));
    }

    private static async Task GetFederationAsync(HttpContext context)
    {
        await WriteBytesAsync(context, await Service(context).GetAllowlistJsonAsync(context.RequestAborted));
    }

    private static AuthorityService Service(HttpContext context) => context.RequestServices.GetRequiredService<AuthorityService>();

    private static bool TryGetRequestId(HttpContext context, out Guid requestId) =>
        Guid.TryParseExact(context.Request.RouteValues["requestId"] as string, "D", out requestId);

    private static async Task<T?> ReadAsync<T>(HttpContext context, JsonTypeInfo<T> typeInfo)
        where T : class
    {
        if (context.Request.ContentType is not { } contentType || !contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
        {
            await ProblemAsync(context, AuthorityErrors.Malformed, StatusCodes.Status415UnsupportedMediaType);
            return null;
        }

        // At most one byte past the cap is read: a large body is refused without being buffered.
        var buffer = new byte[MaxBodyBytes + 1];
        var count = 0;
        int read;
        while (count < buffer.Length && (read = await context.Request.Body.ReadAsync(buffer.AsMemory(count), context.RequestAborted)) > 0)
        {
            count += read;
        }

        if (count > MaxBodyBytes)
        {
            await ProblemAsync(context, AuthorityErrors.Malformed, StatusCodes.Status413PayloadTooLarge);
            return null;
        }

        try
        {
            if (JsonSerializer.Deserialize(buffer.AsSpan(0, count), typeInfo) is { } value)
            {
                return value;
            }
        }
        catch (JsonException)
        {
            // Falls through to the problem answer below.
        }

        await ProblemAsync(context, AuthorityErrors.Malformed);
        return null;
    }

    private static Task AcceptedAsync(HttpContext context, Result<Guid> result)
    {
        if (result.IsFailure)
        {
            return ProblemAsync(context, result.Error);
        }

        context.Response.StatusCode = StatusCodes.Status202Accepted;
        return WriteJsonAsync(context, new AuthorityRequestAccepted(result.Value.ToString("D")), AuthorityJsonContext.Default.AuthorityRequestAccepted);
    }

    private static Task CertificateAsync(HttpContext context, Result<RelayCertificate> result) =>
        result.IsFailure
            ? ProblemAsync(context, result.Error)
            : WriteJsonAsync(context, new AuthorityCertificateIssued(result.Value.Encode()), AuthorityJsonContext.Default.AuthorityCertificateIssued);

    private static Task WriteJsonAsync<T>(HttpContext context, T value, JsonTypeInfo<T> typeInfo) =>
        WriteBytesAsync(context, JsonSerializer.SerializeToUtf8Bytes(value, typeInfo));

    private static async Task WriteBytesAsync(HttpContext context, byte[] json)
    {
        context.Response.ContentType = "application/json";
        context.Response.Headers.CacheControl = "no-store";
        await context.Response.Body.WriteAsync(json, context.RequestAborted);
    }

    private static Task ProblemAsync(HttpContext context, Error error, int? status = null)
    {
        var code = status ?? error.Kind switch
        {
            ErrorKind.Validation => StatusCodes.Status400BadRequest,
            ErrorKind.Unauthorized => StatusCodes.Status401Unauthorized,
            ErrorKind.Forbidden => StatusCodes.Status403Forbidden,
            ErrorKind.NotFound => StatusCodes.Status404NotFound,
            ErrorKind.Conflict => StatusCodes.Status409Conflict,
            ErrorKind.Unprocessable => StatusCodes.Status422UnprocessableEntity,
            ErrorKind.RateLimited => StatusCodes.Status429TooManyRequests,
            _ => StatusCodes.Status500InternalServerError,
        };
        context.Response.StatusCode = code;
        var problem = new AuthorityProblem($"https://stratosmedia.eu/errors/{error.Code}", error.Message, code, error.Code);
        var json = JsonSerializer.SerializeToUtf8Bytes(problem, AuthorityProblemJsonContext.Default.AuthorityProblem);
        context.Response.ContentType = "application/problem+json";
        return context.Response.Body.WriteAsync(json, context.RequestAborted).AsTask();
    }
}
