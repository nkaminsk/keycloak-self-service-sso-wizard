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
package us.illimite.keycloak.idpsetup.providers.jpa;

import java.util.List;

import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupBrandAssetEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileRevisionEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupRateLimitEntity;
import us.illimite.keycloak.idpsetup.models.db.TargetUpdateGuardEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;

/**
 * Contributes the {@code IDENTITY_PROVIDER_SETUP_LINK} table from this extension JAR, including its own
 * Liquibase changelog — no edit to Keycloak's core changelog/persistence files is required.
 */
public class SetupLinkJpaEntityProvider implements JpaEntityProvider {

    @Override
    public List<Class<?>> getEntities() {
        return List.of(IdentityProviderSetupLinkEntity.class, SetupAuditEventEntity.class,
                SetupRateLimitEntity.class, SetupProfileEntity.class, SetupProfileRevisionEntity.class,
                SetupBrandAssetEntity.class,
                IntegrationEventEntity.class, WebhookTargetEntity.class, WebhookDeliveryEntity.class,
                TargetUpdateGuardEntity.class, us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity.class);
    }

    @Override
    public String getChangelogLocation() {
        return "META-INF/idp-setup-changelog.xml";
    }

    @Override
    public String getFactoryId() {
        return SetupLinkJpaEntityProviderFactory.ID;
    }

    @Override
    public void close() {
    }
}
