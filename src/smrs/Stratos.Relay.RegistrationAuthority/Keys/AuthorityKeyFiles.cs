// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Security.Cryptography;
using NSec.Cryptography;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.RegistrationAuthority.Keys;

/// <summary>
/// The authority's two secrets, each a file of 32 random bytes in <c>{DataDir}/identity</c> that only the service's user can read
/// (0600): the Ed25519 signing key (<c>authority.key</c>) and the key of the e-mail and code hashes (<c>hash.key</c>). They are
/// created once by the <c>init</c> command, never by the service itself, so a lost volume never turns silently into a new authority.
/// They are never logged, never in the database, never in configuration.
/// </summary>
internal sealed class AuthorityKeyFiles : IDisposable
{
    /// <summary>The signing key's file name.</summary>
    public const string SigningKeyFile = "authority.key";

    /// <summary>The hash key's file name.</summary>
    public const string HashKeyFile = "hash.key";

    private const int KeyBytes = 32;

    private AuthorityKeyFiles(Key signingKey, byte[] hashKey)
    {
        SigningKey = signingKey;
        HashKey = hashKey;
        PublicKey = signingKey.PublicKey.Export(KeyBlobFormat.RawPublicKey);
    }

    /// <summary>Gets the Ed25519 signing key.</summary>
    public Key SigningKey { get; }

    /// <summary>Gets the signing key's public half, 32 bytes.</summary>
    public byte[] PublicKey { get; }

    /// <summary>Gets the HMAC key of the e-mail and code hashes.</summary>
    public byte[] HashKey { get; }

    /// <summary>Gets the public key in the form nodes configure (<c>Relay:AuthorityKeys</c>).</summary>
    public string PublicKeyText => RelayEncoding.Encode(PublicKey);

    /// <summary>Creates both key files. Refuses when either exists.</summary>
    /// <param name="dataDir">The data folder.</param>
    /// <returns>The public key's text form.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a key file already exists.</exception>
    public static string Create(string dataDir)
    {
        var folder = Path.Combine(dataDir, "identity");
        var signingPath = Path.Combine(folder, SigningKeyFile);
        var hashPath = Path.Combine(folder, HashKeyFile);
        if (File.Exists(signingPath) || File.Exists(hashPath))
        {
            throw new InvalidOperationException("The authority's key files exist already; they are never replaced.");
        }

        Directory.CreateDirectory(folder);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        var seed = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            WriteSecret(signingPath, seed);
            WriteSecret(hashPath, RandomNumberGenerator.GetBytes(KeyBytes));
            using var key = Key.Import(SignatureAlgorithm.Ed25519, seed, KeyBlobFormat.RawPrivateKey);
            return RelayEncoding.Encode(key.PublicKey.Export(KeyBlobFormat.RawPublicKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Loads both keys.</summary>
    /// <param name="dataDir">The data folder.</param>
    /// <returns>The keys.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a file is missing or not 32 bytes.</exception>
    public static AuthorityKeyFiles Load(string dataDir)
    {
        var folder = Path.Combine(dataDir, "identity");
        var seed = ReadSecret(Path.Combine(folder, SigningKeyFile));
        try
        {
            var key = Key.Import(SignatureAlgorithm.Ed25519, seed, KeyBlobFormat.RawPrivateKey);
            return new(key, ReadSecret(Path.Combine(folder, HashKeyFile)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        SigningKey.Dispose();
        CryptographicOperations.ZeroMemory(HashKey);
    }

    private static void WriteSecret(string path, byte[] bytes)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var stream = new FileStream(path, options);
        stream.Write(bytes);
    }

    private static byte[] ReadSecret(string path)
    {
        try
        {
            var bytes = File.ReadAllBytes(path);
            return bytes.Length == KeyBytes
                ? bytes
                : throw new InvalidOperationException($"The key file {Path.GetFileName(path)} is damaged (not {KeyBytes} bytes).");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"The key file {Path.GetFileName(path)} cannot be read; run the 'init' command once to create the keys.", exception);
        }
    }
}
