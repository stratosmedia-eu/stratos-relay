// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Stratos.Core.Database;
using Stratos.Database.Sqlite;

namespace Stratos.Relay.RegistrationAuthority.Data;

/// <summary>
/// The authority's data access: plain ADO.NET with parameters (D-43: no reflection), the same SQL on SQLite and PostgreSQL. Each
/// method that changes more than one row runs in one transaction, and the checks a race could break are repeated inside it.
/// </summary>
/// <param name="db">The connection factory of the active provider.</param>
/// <param name="options">The database options, for the provider's type of the ID columns.</param>
internal sealed class AuthorityStore(IDbConnectionFactory db, IOptions<DatabaseOptions> options)
{
    private const string CertificateColumns = "serial, server_id, public_key, not_before_ms, not_after_ms, certificate, revoked_at_ms, renewed_to";

    /// <summary>
    /// The e-mail hash of a released server ID (<see cref="ReleaseServerAsync"/>): 32 zero bytes. An HMAC-SHA256 is never that, so no
    /// address matches it, and the next registration of the ID may bind its own address.
    /// </summary>
    public static readonly byte[] ReleasedHash = new byte[32];

    private bool IsSqlite => options.Value.Provider == SqliteDatabase.ProviderName;

    /// <summary>Gets the e-mail hash a server ID was registered with.</summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The hash, or <c>null</c> when the server ID was never registered.</returns>
    public async Task<byte[]?> GetEmailHashAsync(Guid serverId, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "SELECT email_hash FROM authority_servers WHERE server_id = @server_id");
        AddId(command, "@server_id", serverId);
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as byte[];
    }

    /// <summary>Tells whether a server ID has a certificate that is neither expired nor revoked.</summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when one is live.</returns>
    public async Task<bool> HasLiveCertificateAsync(Guid serverId, long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await HasLiveCertificateAsync(connection, null, serverId, nowMs, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores a request that waits for its code.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A task that completes when it is stored.</returns>
    public async Task AddRequestAsync(PendingRequest request, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "INSERT INTO authority_requests (request_id, kind, server_id, public_key, email_hash, code_hash, expires_at_ms, attempts) "
            + "VALUES (@request_id, @kind, @server_id, @public_key, @email_hash, @code_hash, @expires_at_ms, 0)");
        AddId(command, "@request_id", request.RequestId);
        Add(command, "@kind", request.Kind);
        AddId(command, "@server_id", request.ServerId);
        Add(command, "@public_key", (object?)request.PublicKey ?? DBNull.Value);
        Add(command, "@email_hash", request.EmailHash);
        Add(command, "@code_hash", request.CodeHash);
        Add(command, "@expires_at_ms", request.ExpiresAtMs);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Gets a request.</summary>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The request, or <c>null</c>.</returns>
    public async Task<PendingRequest?> GetRequestAsync(Guid requestId, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "SELECT request_id, kind, server_id, public_key, email_hash, code_hash, expires_at_ms, attempts FROM authority_requests WHERE request_id = @request_id");
        AddId(command, "@request_id", requestId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new(
            ReadId(reader, 0),
            reader.GetString(1),
            ReadId(reader, 2),
            reader.IsDBNull(3) ? null : (byte[])reader.GetValue(3),
            (byte[])reader.GetValue(4),
            (byte[])reader.GetValue(5),
            reader.GetInt64(6),
            reader.GetInt32(7));
    }

    /// <summary>Counts one attempt at a request's code, atomically.</summary>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="maxAttempts">The most attempts a request has.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when this attempt was still allowed.</returns>
    public async Task<bool> TryCountAttemptAsync(Guid requestId, int maxAttempts, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "UPDATE authority_requests SET attempts = attempts + 1 WHERE request_id = @request_id AND attempts < @max_attempts");
        AddId(command, "@request_id", requestId);
        Add(command, "@max_attempts", maxAttempts);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    /// <summary>Deletes a request; the first caller wins, which makes a code single-use.</summary>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when this call deleted it.</returns>
    public async Task<bool> TryDeleteRequestAsync(Guid requestId, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "DELETE FROM authority_requests WHERE request_id = @request_id");
        AddId(command, "@request_id", requestId);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    /// <summary>Deletes the requests whose code expired.</summary>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many were deleted.</returns>
    public async Task<int> DeleteExpiredRequestsAsync(long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "DELETE FROM authority_requests WHERE expires_at_ms <= @now_ms");
        Add(command, "@now_ms", nowMs);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Registers a server and stores its first certificate, in one transaction. Refused when the server ID has a live certificate or
    /// was registered with another address (checked again under the transaction's lock, so two confirmations cannot both win).
    /// </summary>
    /// <param name="emailHash">The owner's address hash.</param>
    /// <param name="certificate">The new certificate.</param>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when it was stored.</returns>
    public async Task<bool> TryRegisterAsync(byte[] emailHash, CertificateRecord certificate, long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        await using (var insert = Command(connection, transaction,
            "INSERT INTO authority_servers (server_id, email_hash, registered_at_ms) VALUES (@server_id, @email_hash, @now_ms) ON CONFLICT (server_id) DO NOTHING"))
        {
            AddId(insert, "@server_id", certificate.ServerId);
            Add(insert, "@email_hash", emailHash);
            Add(insert, "@now_ms", nowMs);
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        // Locks the server's row (PostgreSQL) or the database (SQLite) until the end of the transaction.
        await using (var touch = Command(connection, transaction, "UPDATE authority_servers SET registered_at_ms = registered_at_ms WHERE server_id = @server_id"))
        {
            AddId(touch, "@server_id", certificate.ServerId);
            await touch.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using (var select = Command(connection, transaction, "SELECT email_hash FROM authority_servers WHERE server_id = @server_id"))
        {
            AddId(select, "@server_id", certificate.ServerId);
            if (await select.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is not byte[] stored)
            {
                return false;
            }

            if (IsReleased(stored))
            {
                // The operator freed this ID: the new owner's address becomes the binding.
                await using var bind = Command(connection, transaction, "UPDATE authority_servers SET email_hash = @email_hash, registered_at_ms = @now_ms WHERE server_id = @server_id");
                Add(bind, "@email_hash", emailHash);
                Add(bind, "@now_ms", nowMs);
                AddId(bind, "@server_id", certificate.ServerId);
                await bind.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (!CryptographicOperations.FixedTimeEquals(stored, emailHash))
            {
                return false;
            }
        }

        if (await HasLiveCertificateAsync(connection, transaction, certificate.ServerId, nowMs, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        await InsertCertificateAsync(connection, transaction, certificate, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Gets a certificate by its serial number.</summary>
    /// <param name="serial">The serial number.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The certificate, or <c>null</c>.</returns>
    public async Task<CertificateRecord?> GetCertificateAsync(byte[] serial, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, $"SELECT {CertificateColumns} FROM authority_certificates WHERE serial = @serial");
        Add(command, "@serial", serial);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new(
            (byte[])reader.GetValue(0),
            ReadId(reader, 1),
            (byte[])reader.GetValue(2),
            reader.GetInt64(3),
            reader.GetInt64(4),
            reader.GetString(5),
            reader.IsDBNull(6) ? null : reader.GetInt64(6),
            reader.IsDBNull(7) ? null : (byte[])reader.GetValue(7));
    }

    /// <summary>Stores a renewal: marks the current certificate renewed and adds its successor, in one transaction.</summary>
    /// <param name="currentSerial">The serial of the certificate being renewed.</param>
    /// <param name="next">The successor.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>false</c> when the current certificate was renewed or revoked meanwhile.</returns>
    public async Task<bool> TryRenewAsync(byte[] currentSerial, CertificateRecord next, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        // The same lock a revocation takes, so the two run one after the other: a revocation then sees the successor too (audit A13, L3).
        await LockServerAsync(connection, transaction, next.ServerId, cancellationToken).ConfigureAwait(false);
        await using (var mark = Command(connection, transaction,
            "UPDATE authority_certificates SET renewed_to = @next WHERE serial = @serial AND renewed_to IS NULL AND revoked_at_ms IS NULL"))
        {
            Add(mark, "@next", next.Serial);
            Add(mark, "@serial", currentSerial);
            if (await mark.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) != 1)
            {
                return false;
            }
        }

        await InsertCertificateAsync(connection, transaction, next, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Revokes every certificate of a server ID that has not expired.</summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many certificates were revoked now.</returns>
    public async Task<int> RevokeServerAsync(Guid serverId, long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await LockServerAsync(connection, transaction, serverId, cancellationToken).ConfigureAwait(false);
        var count = await RevokeLiveAsync(connection, transaction, serverId, nowMs, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return count;
    }

    /// <summary>
    /// Frees a server ID for the support case (squatting, a lost owner address): revokes its live certificates and erases the
    /// e-mail binding, in one transaction. The certificate rows stay, because the revoked ones must stay on the signed list until
    /// they expire; only the address binding goes (its hash becomes <see cref="ReleasedHash"/>).
    /// </summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many certificates were revoked now, or <c>null</c> when the server ID was never registered.</returns>
    public async Task<int?> ReleaseServerAsync(Guid serverId, long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        if (!await LockServerAsync(connection, transaction, serverId, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var count = await RevokeLiveAsync(connection, transaction, serverId, nowMs, cancellationToken).ConfigureAwait(false);
        await using (var free = Command(connection, transaction, "UPDATE authority_servers SET email_hash = @email_hash WHERE server_id = @server_id"))
        {
            Add(free, "@email_hash", ReleasedHash);
            AddId(free, "@server_id", serverId);
            await free.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return count;
    }

    /// <summary>Counts the certificates that have not expired, revoked or not: the most the signed revocation list could ever hold.</summary>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The number of certificates.</returns>
    public async Task<long> CountUnexpiredCertificatesAsync(long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "SELECT COUNT(*) FROM authority_certificates WHERE not_after_ms > @now_ms");
        Add(command, "@now_ms", nowMs);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Counts the first certificates (registrations; a renewal's successor is not one) a server ID got since a time. A first
    /// certificate is one no other certificate names as its successor.
    /// </summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="sinceMs">The start of the period.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The number of registrations.</returns>
    public async Task<int> CountRegistrationsSinceAsync(Guid serverId, long sinceMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "SELECT COUNT(*) FROM authority_certificates c WHERE c.server_id = @server_id AND c.not_before_ms >= @since_ms "
            + "AND NOT EXISTS (SELECT 1 FROM authority_certificates p WHERE p.renewed_to = c.serial)");
        AddId(command, "@server_id", serverId);
        Add(command, "@since_ms", sinceMs);
        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>Lists the serials of revoked certificates that have not expired (an expired one needs no list entry).</summary>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The serial numbers.</returns>
    public async Task<IReadOnlyList<byte[]>> ListRevokedAsync(long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "SELECT serial FROM authority_certificates WHERE revoked_at_ms IS NOT NULL AND not_after_ms > @now_ms");
        Add(command, "@now_ms", nowMs);
        var serials = new List<byte[]>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            serials.Add((byte[])reader.GetValue(0));
        }

        return serials;
    }

    /// <summary>Admits a relay to the federation, or replaces its key.</summary>
    /// <param name="relayId">The relay ID.</param>
    /// <param name="publicKey">Its identity key.</param>
    /// <param name="nowMs">The current time.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A task that completes when it is stored.</returns>
    public async Task AdmitRelayAsync(string relayId, byte[] publicKey, long nowMs, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null,
            "INSERT INTO authority_relays (relay_id, public_key, admitted_at_ms) VALUES (@relay_id, @public_key, @now_ms) "
            + "ON CONFLICT (relay_id) DO UPDATE SET public_key = excluded.public_key, admitted_at_ms = excluded.admitted_at_ms");
        Add(command, "@relay_id", relayId);
        Add(command, "@public_key", publicKey);
        Add(command, "@now_ms", nowMs);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes a relay from the federation.</summary>
    /// <param name="relayId">The relay ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when it was admitted.</returns>
    public async Task<bool> RemoveRelayAsync(string relayId, CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "DELETE FROM authority_relays WHERE relay_id = @relay_id");
        Add(command, "@relay_id", relayId);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    /// <summary>Lists the admitted relays.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>Relay ID and key of each.</returns>
    public async Task<IReadOnlyList<(string RelayId, byte[] Key)>> ListRelaysAsync(CancellationToken cancellationToken)
    {
        await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = Command(connection, null, "SELECT relay_id, public_key FROM authority_relays");
        var relays = new List<(string, byte[])>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            relays.Add((reader.GetString(0), (byte[])reader.GetValue(1)));
        }

        return relays;
    }

    /// <summary>Whether an e-mail hash is the marker of a released server ID.</summary>
    /// <param name="emailHash">The stored hash.</param>
    /// <returns><c>true</c> for <see cref="ReleasedHash"/>.</returns>
    public static bool IsReleased(byte[] emailHash) => CryptographicOperations.FixedTimeEquals(emailHash, ReleasedHash);

    // Takes the server's row lock (PostgreSQL) or the database's write lock (SQLite) until the end of the transaction.
    private async Task<bool> LockServerAsync(DbConnection connection, DbTransaction transaction, Guid serverId, CancellationToken cancellationToken)
    {
        await using var touch = Command(connection, transaction, "UPDATE authority_servers SET registered_at_ms = registered_at_ms WHERE server_id = @server_id");
        AddId(touch, "@server_id", serverId);
        return await touch.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }

    private async Task<int> RevokeLiveAsync(DbConnection connection, DbTransaction transaction, Guid serverId, long nowMs, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction,
            "UPDATE authority_certificates SET revoked_at_ms = @now_ms WHERE server_id = @server_id AND revoked_at_ms IS NULL AND not_after_ms > @now_ms");
        AddId(command, "@server_id", serverId);
        Add(command, "@now_ms", nowMs);
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> HasLiveCertificateAsync(DbConnection connection, DbTransaction? transaction, Guid serverId, long nowMs, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction,
            "SELECT COUNT(*) FROM authority_certificates WHERE server_id = @server_id AND revoked_at_ms IS NULL AND not_after_ms > @now_ms");
        AddId(command, "@server_id", serverId);
        Add(command, "@now_ms", nowMs);
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture) > 0;
    }

    private async Task InsertCertificateAsync(DbConnection connection, DbTransaction transaction, CertificateRecord certificate, CancellationToken cancellationToken)
    {
        await using var insert = Command(connection, transaction,
            $"INSERT INTO authority_certificates ({CertificateColumns}) VALUES (@serial, @server_id, @public_key, @not_before_ms, @not_after_ms, @certificate, NULL, NULL)");
        Add(insert, "@serial", certificate.Serial);
        AddId(insert, "@server_id", certificate.ServerId);
        Add(insert, "@public_key", certificate.PublicKey);
        Add(insert, "@not_before_ms", certificate.NotBeforeMs);
        Add(insert, "@not_after_ms", certificate.NotAfterMs);
        Add(insert, "@certificate", certificate.Certificate);
        await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static DbCommand Command(DbConnection connection, DbTransaction? transaction, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        return command;
    }

    private void AddId(DbCommand command, string name, Guid id) => Add(command, name, IsSqlite ? id.ToString("D") : id);

    private Guid ReadId(DbDataReader reader, int ordinal) => IsSqlite ? Guid.Parse(reader.GetString(ordinal)) : reader.GetGuid(ordinal);

    private static void Add(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
