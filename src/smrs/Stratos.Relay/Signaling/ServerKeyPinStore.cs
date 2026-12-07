// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Stratos.Core.Database;
using Stratos.Database.Sqlite;

namespace Stratos.Relay.Signaling;

/// <summary>
/// Trust on first use for server keys (SMRS-01.2): the first verified registration of a server ID pins its public key, and
/// later ones must bring the same key. Plain ADO.NET, no reflection (D-43); the same SQL on both providers.
/// </summary>
/// <param name="db">The connection factory of the active provider.</param>
/// <param name="options">The database options, for the provider's type of the ID column.</param>
internal sealed class ServerKeyPinStore(IDbConnectionFactory db, IOptions<DatabaseOptions> options)
{
    /// <summary>Pins the key of a new server ID, or compares it with the pinned one.</summary>
    /// <param name="serverId">The verified server ID.</param>
    /// <param name="publicKey">The verified public key, 32 bytes.</param>
    /// <param name="allowNewPin">
    /// Asked only when the server ID is new, just before the row is written; <c>false</c> refuses the pin. <c>null</c> allows it.
    /// </param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>Whether the key was pinned now, matches, differs, or a new pin was refused by <paramref name="allowNewPin"/>.</returns>
    public async Task<ServerKeyPinResult> PinOrMatchAsync(
        Guid serverId,
        ReadOnlyMemory<byte> publicKey,
        Func<bool>? allowNewPin,
        CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        if (await SelectPinnedAsync(connection, serverId, cancellationToken).ConfigureAwait(false) is { } existing)
        {
            return Compare(existing, publicKey.Span);
        }

        if (allowNewPin is not null && !allowNewPin())
        {
            return ServerKeyPinResult.NewPinRefused;
        }

        await using (var insert = connection.CreateCommand())
        {
            insert.CommandText = "INSERT INTO server_keys (server_id, public_key) VALUES (@server_id, @public_key) ON CONFLICT (server_id) DO NOTHING";
            AddServerId(insert, serverId);
            AddParameter(insert, "@public_key", publicKey.ToArray());
            if (await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1)
            {
                return ServerKeyPinResult.Pinned;
            }
        }

        // Another first registration of this ID won the race between our select and our insert.
        var pinned = await SelectPinnedAsync(connection, serverId, cancellationToken).ConfigureAwait(false);
        return pinned is null ? ServerKeyPinResult.Mismatch : Compare(pinned, publicKey.Span);
    }

    private static ServerKeyPinResult Compare(byte[] pinned, ReadOnlySpan<byte> publicKey) =>
        CryptographicOperations.FixedTimeEquals(pinned, publicKey) ? ServerKeyPinResult.Matched : ServerKeyPinResult.Mismatch;

    private async Task<byte[]?> SelectPinnedAsync(DbConnection connection, Guid serverId, CancellationToken cancellationToken)
    {
        await using var select = connection.CreateCommand();
        select.CommandText = "SELECT public_key FROM server_keys WHERE server_id = @server_id";
        AddServerId(select, serverId);
        return await select.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as byte[];
    }

    /// <summary>
    /// Removes the pin of a server ID, so its next registration pins a new key. Only the relay's operator may do this
    /// (a command line comes with the relay's administration card); nothing on the network reaches it.
    /// </summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when a pin was removed.</returns>
    public async Task<bool> ResetAsync(Guid serverId, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var delete = connection.CreateCommand();
        delete.CommandText = "DELETE FROM server_keys WHERE server_id = @server_id";
        AddServerId(delete, serverId);
        return await delete.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    private void AddServerId(DbCommand command, Guid serverId) =>
        AddParameter(command, "@server_id", options.Value.Provider == SqliteDatabase.ProviderName ? serverId.ToString("D") : serverId);

    private static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
