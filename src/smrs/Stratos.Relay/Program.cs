// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay;

// Stratos Media Relay Server (SMRS), headless. Everything the host is made of is in RelayHost.
return await RelayHost.RunAsync(args, Console.Error);
