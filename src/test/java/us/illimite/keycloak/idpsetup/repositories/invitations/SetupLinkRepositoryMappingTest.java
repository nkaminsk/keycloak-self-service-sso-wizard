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
package us.illimite.keycloak.idpsetup.repositories.invitations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import jakarta.persistence.OptimisticLockException;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.IdentityProviderSetupLinkEntity;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class SetupLinkRepositoryMappingTest {

    @Test
    public void sharedScopeAndLegacyScopeSurviveRepositoryRoundTrips() {
        var link = new IdentityProviderSetupLink(); link.setOrganizationIds(java.util.Set.of("a", "b"));
        var entity = new IdentityProviderSetupLinkEntity(); SetupLinkRepository.toEntity(link, entity);
        var restored = SetupLinkRepository.toModel(entity);
        assertEquals(java.util.Set.of("a", "b"), restored.getOrganizationIds());
        assertEquals(null, restored.getOrganizationId());
        assertThrows(UnsupportedOperationException.class, () -> restored.getOrganizationIds().add("c"));
        entity.setOrganizationId("legacy");
        assertEquals(java.util.Set.of("legacy"), SetupLinkRepository.toModel(entity).getOrganizationIds());
    }

    @Test
    public void strictTestAndOptionalActivationPolicySurviveMapping() {
        IdentityProviderSetupLinkEntity optional = new IdentityProviderSetupLinkEntity();
        assertEquals(false, SetupLinkRepository.toModel(optional).isRequireTwoSuccessfulTests());
        IdentityProviderSetupLink strict = new IdentityProviderSetupLink();
        strict.setRequireTwoSuccessfulTests(true);
        strict.setActivationPolicyJson("{\"type\":\"UNIFIED_STAFF_V1\",\"fingerprint\":\"issuer-pinned\"}");
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        SetupLinkRepository.toEntity(strict, entity);
        assertEquals(true, SetupLinkRepository.toModel(entity).isRequireTwoSuccessfulTests());
        assertEquals(strict.getActivationPolicyJson(), SetupLinkRepository.toModel(entity).getActivationPolicyJson());
        assertEquals(null, SetupLinkRepository.toModel(optional).getActivationPolicyJson());
    }

    @Test
    public void preservesTheTargetSnapshotAndReadsVersionFromTheManagedEntity() {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setTargetProviderInternalId("provider-id");
        link.setTargetProviderAliasSnapshot("acme-oidc");
        link.setTargetProviderFingerprint("structural-fingerprint");
        link.setTargetProviderOrganizationId("acme");

        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setVersion(7L);
        SetupLinkRepository.toEntity(link, entity);
        IdentityProviderSetupLink restored = SetupLinkRepository.toModel(entity);

        assertEquals("provider-id", restored.getTargetProviderInternalId());
        assertEquals("acme-oidc", restored.getTargetProviderAliasSnapshot());
        assertEquals("structural-fingerprint", restored.getTargetProviderFingerprint());
        assertEquals("acme", restored.getTargetProviderOrganizationId());
        assertEquals(7L, restored.getVersion());
    }

    @Test
    public void staleModelVersionCannotOverwriteManagedEntity() {
        IdentityProviderSetupLink stale = new IdentityProviderSetupLink();
        stale.setVersion(6L);
        IdentityProviderSetupLinkEntity current = new IdentityProviderSetupLinkEntity();
        current.setVersion(7L);

        assertThrows(
                OptimisticLockException.class,
                () -> SetupLinkRepository.requireCurrentVersion(stale, current));
    }

    @Test
    public void frozenProfileAuthoritySurvivesMapping() {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        SetupPolicy policy = SetupPolicy.generic();
        link.setProfileId("published-profile");
        link.setProfileRevision(3);
        link.setPolicySnapshotJson(policy.canonicalJson());
        link.setPolicyHash(policy.hash());

        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        SetupLinkRepository.toEntity(link, entity);
        IdentityProviderSetupLink restored = SetupLinkRepository.toModel(entity);
        assertEquals("published-profile", restored.getProfileId());
        assertEquals(Integer.valueOf(3), restored.getProfileRevision());
        assertEquals(policy.canonicalJson(), restored.getPolicySnapshotJson());
        assertEquals(policy.hash(), restored.getPolicyHash());
    }

    @Test
    public void genericPolicySnapshotSurvivesWithoutAnExplicitProfile() {
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        SetupPolicy policy = SetupPolicy.generic();
        link.setPolicySnapshotJson(policy.canonicalJson());
        link.setPolicyHash(policy.hash());
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        SetupLinkRepository.toEntity(link, entity);
        IdentityProviderSetupLink restored = SetupLinkRepository.toModel(entity);
        assertEquals(null, restored.getProfileId());
        assertEquals(null, restored.getProfileRevision());
        assertEquals(policy.canonicalJson(), restored.getPolicySnapshotJson());
        assertEquals(policy.hash(), restored.getPolicyHash());
    }

    @Test
    public void storedPurposeMustBeAnExplicitCurrentValue() {
        IdentityProviderSetupLinkEntity entity = new IdentityProviderSetupLinkEntity();
        entity.setPurpose(null);
        assertThrows(NullPointerException.class, () -> SetupLinkRepository.toModel(entity));
        for (String purpose : new String[] { "", " ", "UPDATE_SECURITY" }) {
            entity.setPurpose(purpose);
            assertThrows(IllegalArgumentException.class, () -> SetupLinkRepository.toModel(entity));
        }
    }
}
