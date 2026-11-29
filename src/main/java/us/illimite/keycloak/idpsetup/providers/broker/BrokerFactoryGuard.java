/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.providers.broker;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.broker.provider.IdentityProvider;
import org.keycloak.models.KeycloakSessionFactory;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;

/**
 * Draft admission ({@link DraftBrokerGuard}) and backchannel pinning are implemented by this extension's replacements
 * for Keycloak's built-in {@code oidc} and {@code saml} broker factories. Keycloak activates only the highest-ordered
 * factory per id, so another provider that outranks them would silently disable both protections. Setup refuses to
 * create or activate connections in that case.
 */
public final class BrokerFactoryGuard {
    private BrokerFactoryGuard() {
    }

    public static void requireActive(KeycloakSessionFactory factories) {
        Object oidc = factories.getProviderFactory(IdentityProvider.class, "oidc");
        Object saml = factories.getProviderFactory(IdentityProvider.class, "saml");
        if (!(oidc instanceof SetupOidcIdentityProviderFactory) || !(saml instanceof SetupSamlIdentityProviderFactory)) {
            throw new IdentityProviderSetupException("broker_guard_inactive",
                    "Another provider replaces the oidc or saml broker factory this extension requires",
                    Status.SERVICE_UNAVAILABLE);
        }
    }
}
