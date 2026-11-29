/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.config;

import java.util.Map;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

import us.illimite.keycloak.scim.providers.events.ScimMaintenanceFactory;

/**
 * Provisioning ships inside the SSO extension and stays inert unless the deployment turns it on. Keycloak decides
 * which providers exist only during {@code kc.sh build}, so an optimized image needs the flag at build time to include
 * the add-on, and at run time to keep it on.
 */
public final class ProvisioningFeature {
    public static final String ENV = "KC_IDP_SETUP_PROVISIONING_ENABLED";

    private ProvisioningFeature() {}

    /** The run-time switch. Built-in add-on routes and timers also check it, so turning it off makes them inert. */
    public static boolean enabled() {
        return enabled(System.getenv());
    }

    public static boolean enabled(Map<String, String> env) {
        return "true".equalsIgnoreCase(env.get(ENV));
    }

    /** True when the add-on's providers were built into this server. */
    public static boolean installed(KeycloakSessionFactory factory) {
        return factory != null && factory.getProviderFactory(EventListenerProvider.class, ScimMaintenanceFactory.ID) != null;
    }

    /** Turned on now and built in: the only condition under which the SSO wizard may offer or use provisioning. */
    public static boolean available(Map<String, String> env, KeycloakSessionFactory factory) {
        return enabled(env) && installed(factory);
    }

    public static boolean available(KeycloakSession session) {
        // The flag is checked first so an off deployment never consults the session factory.
        return session != null && enabled() && installed(session.getKeycloakSessionFactory());
    }
}
