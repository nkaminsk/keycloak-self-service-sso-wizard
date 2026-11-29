/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.models.network;

import java.net.InetAddress;
import java.net.URI;
import java.util.Set;

/** Normalized URI plus the complete DNS answer set that an outbound client must pin for the request. */
public record ResolvedEndpoint(URI uri, Set<InetAddress> addresses) {
    public ResolvedEndpoint {
        if (uri == null || addresses == null || addresses.isEmpty()) {
            throw new IllegalArgumentException("Resolved endpoint requires a URI and at least one address");
        }
        addresses = Set.copyOf(addresses);
    }
}
