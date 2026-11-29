/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.providers.rest;

import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

import us.illimite.keycloak.idpsetup.controllers.SetupAppResource;

/**
 * Mounts {@link SetupAppResource} at {@code /realms/{realm}/idp-setup}. Replaces the former core edit to
 * {@code RealmsResource}.
 */
public class SetupAppRealmResourceProvider implements RealmResourceProvider, RealmResourceProviderFactory {

    public static final String ID = "idp-setup";

    private final KeycloakSession session;

    public SetupAppRealmResourceProvider() {
        // Factory instance (no session).
        this.session = null;
    }

    public SetupAppRealmResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new SetupAppResource(session);
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new SetupAppRealmResourceProvider(session);
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void init(Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
