package us.illimite.keycloak.idpsetup.services.invitations;

import static org.junit.Assert.*;
import java.util.Set;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class SetupPolicySnapshotTest {
    @Test public void oldStaffAuthorityAndRealmSigningPoliciesNeedReplacementInvitations() {
        var generic = SetupPolicy.generic();
        var signerPolicy = new SetupPolicy(generic.schemaVersion(), generic.allowedProtocols(), generic.allowedProviderIds(),
                Set.of(SetupPolicy.OidcAuthMethod.private_key_jwt), generic.defaultTtlSeconds(), generic.maxTtlSeconds(),
                generic.requireTwoSuccessfulTests(), generic.allowDraftCorrections(), generic.mappings(), generic.branding(),
                generic.completion(), generic.maintenanceCapabilities(), generic.domains());
        for (boolean staff : java.util.List.of(false, true)) {
            var policy = staff ? generic : signerPolicy;
            var link = new IdentityProviderSetupLink();
            link.setPolicySnapshotJson(policy.canonicalJson()); link.setPolicyHash(policy.hash());
            if (staff) link.setActivationPolicyJson("{\"type\":\"UNIFIED_STAFF_V1\"}");
            var error = assertThrows(IdentityProviderSetupException.class, () -> IdentityProviderSetupService.frozenPolicy(link));
            assertEquals(staff ? "retired_activation_policy" : "retired_oidc_authentication", error.getError());
            assertEquals(policy.canonicalJson(), link.getPolicySnapshotJson());
        }
    }

    @Test public void retiredDomainInvitationMustBeReissuedWithoutWeakeningItsSnapshot() {
        var issued = SetupPolicy.parse(SetupPolicy.generic().canonicalJson()
                .replace("\"verificationRequired\":false", "\"verificationRequired\":true"));
        var link = new IdentityProviderSetupLink();
        link.setPolicySnapshotJson(issued.canonicalJson());
        link.setPolicyHash(issued.hash());
        var failure = assertThrows(IdentityProviderSetupException.class,
                () -> IdentityProviderSetupService.frozenPolicy(link));
        assertEquals("retired_domain_policy", failure.getError());
        assertEquals(jakarta.ws.rs.core.Response.Status.CONFLICT, failure.getStatus());
        assertEquals(issued.canonicalJson(), link.getPolicySnapshotJson());
        assertEquals(issued.hash(), link.getPolicyHash());
    }
    @Test public void missingSnapshotCannotAcquireGenericPolicy() {
        assertThrows(IllegalStateException.class,
                () -> IdentityProviderSetupService.frozenPolicy(new IdentityProviderSetupLink()));
    }

    @Test public void genericLinksStillUseTheirIssuedSnapshot() {
        SetupPolicy issued = SetupPolicy.generic();
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setPolicySnapshotJson(issued.canonicalJson());
        link.setPolicyHash(issued.hash());
        assertEquals(issued, IdentityProviderSetupService.frozenPolicy(link));
        link.setPolicyHash(null);
        assertThrows(IllegalStateException.class, () -> IdentityProviderSetupService.frozenPolicy(link));
    }

    @Test public void frozenLinkRejectsHashDrift() {
        SetupPolicy issued = SetupPolicy.generic().narrow(Set.of(SetupPolicy.Protocol.oidc), 5, true);
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setProfileId("owner-profile");
        link.setProfileRevision(2);
        link.setPolicySnapshotJson(issued.canonicalJson());
        link.setPolicyHash(issued.hash());
        assertEquals(Set.of(SetupPolicy.Protocol.oidc), IdentityProviderSetupService.frozenPolicy(link).allowedProtocols());
        link.setPolicyHash(SetupPolicy.generic().hash());
        assertThrows(IllegalStateException.class, () -> IdentityProviderSetupService.frozenPolicy(link));
    }
    @Test public void inheritedCompletionIsSavedInGenericInvitationAndNeverRefilledFromCurrentSettings() {
        try(var db=new us.illimite.keycloak.idpsetup.services.profiles.InstanceProfilesTest.Database()) {
            var owner=new us.illimite.keycloak.idpsetup.security.SetupLinkActor("owner",true,o->false);
            db.instance().setSettings(owner,Set.of(),null,null,true,"https://help.example/guide",true,"https://app.example/done");
            var issued=db.service("a").resolve(owner,null,null,null,null,null,null);
            var link=new IdentityProviderSetupLink();
            link.setPolicySnapshotJson(issued.policy().canonicalJson());
            link.setPolicyHash(issued.policyHash());
            db.instance().setSettings(owner,Set.of(),null,null,true,"https://new.example/help",true,null);
            var frozen=IdentityProviderSetupService.frozenPolicy(link);
            assertEquals("https://help.example/guide",frozen.completion().supportUrl());
            assertEquals("https://app.example/done",frozen.completion().returnUrl());
            assertNull(db.service("a").safeCompletion(frozen).supportUrl());
            assertNull(db.service("a").safeCompletion(frozen).returnUrl());
            assertEquals("https://new.example/help",db.service("a").resolve(owner,null,null,null,null,null,null).policy().completion().supportUrl());
        }
    }
}
