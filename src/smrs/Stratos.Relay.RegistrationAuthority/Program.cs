// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.RegistrationAuthority;

// The registration authority of the relays (SMRS-03), headless. A first argument that names a command runs it and exits.
return await AuthorityHost.RunAsync(args, Console.Out, Console.Error);
