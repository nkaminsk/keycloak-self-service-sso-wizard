package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import org.junit.Test;
import jakarta.persistence.EntityManager;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;

public class ProvisioningCleanupTest {
    static final long NOW=3_000_000;
    static ProvisioningCleanup cleanup(EntityManager em,ProvisioningCleanup.Ownership ownership){return new ProvisioningCleanup(em,ProvisioningPolicy.defaults(),c->ownership);}
    static ProvisioningConnectionEntity connection(EntityManager em){return em.find(ProvisioningConnectionEntity.class,"connection");}
    static void credential(EntityManager em,String id,long expiry,boolean revoked,Long at){var c=new ProvisioningCredentialEntity();c.id=id;c.realmId="realm";c.connectionId="connection";c.secretHash="hash";c.expiresAt=expiry;c.revoked=revoked;c.revokedAt=at;em.persist(c);em.flush();}
    static void resource(EntityManager em,String id){var r=new ProvisionedResourceEntity();r.id=id;r.realmId="realm";r.connectionId="connection";r.nativeId=id;r.kind="USER";r.externalIdHash=id;r.active=true;em.persist(r);em.flush();}
    @Test public void cursorAdvancesPastActiveRowsAndSelectionIsBounded(){ProvisioningAdmissionTest.database(em->{
        for(String id:new String[]{"a","b","c"}){var c=new ProvisioningConnectionEntity();c.organizationId="org";c.id=id;c.realmId="realm";c.clientBindingHash=id;c.state="ACTIVE";em.persist(c);}em.flush();
        var first=ProvisioningCleanup.candidates(em,NOW,2);assertEquals(2,first.size());
        first.forEach(scope->cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(scope,NOW,100));
        var second=ProvisioningCleanup.candidates(em,NOW,2);assertEquals(2,second.size());assertTrue(second.stream().noneMatch(first::contains));
    });}
    @Test public void legacyTimestampInitializationSharesTheChildWorkBudget(){ProvisioningAdmissionTest.database(em->{
        credential(em,"unknown-a",100,true,null);credential(em,"unknown-b",100,true,null);credential(em,"expired",100,false,null);
        var stats=cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),NOW,2);
        assertEquals(0,stats.deleted());assertNotNull(em.find(ProvisioningCredentialEntity.class,"expired"));
    });}
    @Test public void routineActiveSweepPreservesOwnerRevisionButRecoveryChangesIt(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);row.stateChangedAt=1L;em.flush();long before=row.version;
        cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),NOW,100);
        assertEquals(before,row.version);
        cleanup(em,ProvisioningCleanup.Ownership.BROKEN_BINDING).clean(ProvisioningAdmissionTest.scope(),NOW+1,100);
        assertTrue(row.version>before);assertEquals("RECOVERY_REQUIRED",row.state);
    });}
    @Test public void credentialGraceUsesExpiryOrRevocationAndPreservesLiveTokens(){ProvisioningAdmissionTest.database(em->{
        credential(em,"expired-old",100,false,null);credential(em,"expired-boundary",408000,false,null);
        credential(em,"expired-recent",408001,false,null);credential(em,"live",NOW+1,false,null);
        credential(em,"revoked-old",NOW+100,true,100L);credential(em,"revoked-unknown",NOW+100,true,null);
        var stats=cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),NOW,100);
        assertEquals(3,stats.credentialsDeleted());assertNotNull(em.find(ProvisioningCredentialEntity.class,"live"));
        assertNotNull(em.find(ProvisioningCredentialEntity.class,"expired-recent"));assertEquals(Long.valueOf(NOW),em.find(ProvisioningCredentialEntity.class,"revoked-unknown").revokedAt);
        assertEquals(0,stats.connectionsDeleted());
    });}
    @Test public void unknownDraftTimestampStartsGraceAndThenDeletesOnlyMetadata(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);row.state="DRAFT";row.stateChangedAt=null;resource(em,"ownership");
        var service=cleanup(em,ProvisioningCleanup.Ownership.PRESENT);
        assertEquals(0,service.clean(ProvisioningAdmissionTest.scope(),NOW,100).deleted());assertEquals(Long.valueOf(NOW),row.stateChangedAt);
        assertEquals(2,service.clean(ProvisioningAdmissionTest.scope(),NOW+2592000,100).deleted());assertNull(connection(em));
    });}
    @Test public void brokenLiveOwnershipIsRetainedIndefinitelyWithoutInvitationDependency(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);row.clientId="deleted-client";row.targetProviderId="deleted-provider";row.stateChangedAt=1L;resource(em,"ownership");
        var service=cleanup(em,ProvisioningCleanup.Ownership.BROKEN_BINDING);
        assertEquals(1,service.clean(ProvisioningAdmissionTest.scope(),NOW,100).recoveryRequired());assertEquals("RECOVERY_REQUIRED",row.state);
        assertEquals(0,service.clean(ProvisioningAdmissionTest.scope(),NOW+2592001,100).deleted());assertNotNull(em.find(ProvisionedResourceEntity.class,"ownership"));
    });}
    @Test public void missingOrganizationGetsGraceButReappearingOrganizationCancelsIt(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);resource(em,"ownership");
        assertEquals(0,cleanup(em,ProvisioningCleanup.Ownership.MISSING_ORGANIZATION).clean(ProvisioningAdmissionTest.scope(),NOW,100).deleted());assertEquals(Long.valueOf(NOW),row.orphanedAt);
        cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),NOW+1,100);assertNull(row.orphanedAt);
        cleanup(em,ProvisioningCleanup.Ownership.MISSING_ORGANIZATION).clean(ProvisioningAdmissionTest.scope(),NOW+2,100);
        assertEquals(2,cleanup(em,ProvisioningCleanup.Ownership.MISSING_ORGANIZATION).clean(ProvisioningAdmissionTest.scope(),NOW+2592002,100).deleted());
    });}
    @Test public void cleanupIsExactlyBoundedAndRepeatedSweepsCompleteOldDisabledMetadata(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);row.state="DISABLED";row.stateChangedAt=1L;for(int i=0;i<5;i++)resource(em,"r"+i);
        var service=cleanup(em,ProvisioningCleanup.Ownership.PRESENT);
        assertEquals(2,service.clean(ProvisioningAdmissionTest.scope(),NOW,2).deleted());assertNotNull(connection(em));
        assertEquals(2,service.clean(ProvisioningAdmissionTest.scope(),NOW+1,2).deleted());assertNotNull(connection(em));
        assertEquals(2,service.clean(ProvisioningAdmissionTest.scope(),NOW+2,2).deleted());assertNull(connection(em));
        assertEquals(0,service.clean(ProvisioningAdmissionTest.scope(),NOW+3,2).deleted());
    });}
    @Test public void activeConnectionsAndCurrentTombstonesSurviveOldOrMissingInvitations(){ProvisioningAdmissionTest.database(em->{
        var row=connection(em);row.stateChangedAt=1L;resource(em,"tombstone");em.find(ProvisionedResourceEntity.class,"tombstone").deleted=true;
        var stats=cleanup(em,ProvisioningCleanup.Ownership.PRESENT).clean(ProvisioningAdmissionTest.scope(),NOW,100);
        assertEquals(0,stats.deleted());assertEquals(NOW,row.checkedAt);assertNotNull(em.find(ProvisionedResourceEntity.class,"tombstone"));
    });}
}
