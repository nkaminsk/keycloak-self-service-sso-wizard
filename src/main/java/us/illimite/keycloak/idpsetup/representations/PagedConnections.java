/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.representations;

import java.util.List;

/** One bounded page and the total number of matching, authorized native connections. */
public record PagedConnections(
        List<IdentityProviderConnectionSummary> items,
        long total,
        int first,
        int max) {}
