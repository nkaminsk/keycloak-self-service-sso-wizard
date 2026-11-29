/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.services.audit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.db.SetupAuditEventEntity;

public class SetupAuditServiceTest {

    @Test public void sharedLifecycleEmitsOneScopedEventPerOrganizationIncludingProbeSuccess() {
        var rows = new ArrayList<SetupAuditEventEntity>();
        var published = new ArrayList<SetupAuditService.AuditEvent>();
        var audit = new SetupAuditService(rows::add, () -> java.util.UUID.randomUUID().toString(), () -> 123, published::add);
        var link = link(); link.setOrganizationIds(java.util.Set.of("org-b", "org-a"));
        link.setTokenHash("capability-secret"); link.setPolicySnapshotJson("private-policy");
        for (var type : List.of(SetupAuditEventType.ACTIVATED, SetupAuditEventType.TEST_SUCCEEDED)) {
            audit.recordForLink(link, type, "actor", SetupAuditService.Outcome.SUCCESS, null);
        }
        assertEquals(List.of("org-a", "org-b", "org-a", "org-b"),
                published.stream().map(SetupAuditService.AuditEvent::organizationId).toList());
        assertEquals(4, rows.size());
        assertEquals(4, rows.stream().map(SetupAuditEventEntity::getId).distinct().count());
        for (var event : published) {
            assertEquals("realm", event.realmId()); assertEquals("link", event.setupLinkId());
            assertEquals("provider", event.targetProviderId()); assertEquals("actor", event.actorId());
            org.junit.Assert.assertFalse(event.toString().contains("capability-secret"));
            org.junit.Assert.assertFalse(event.toString().contains("private-policy"));
        }
    }

    @Test public void legacyOrganizationAndTrueRealmLinksStillEmitExactlyOneEvent() {
        var published = new ArrayList<SetupAuditService.AuditEvent>();
        var audit = new SetupAuditService(row -> {}, () -> "id", () -> 123, published::add);
        var link = link(); link.setOrganizationId("legacy-org");
        audit.recordForLink(link, SetupAuditEventType.LINK_ISSUED, "actor", SetupAuditService.Outcome.SUCCESS, null);
        assertEquals(1, published.size()); assertEquals("legacy-org", published.get(0).organizationId());
        published.clear(); link.setOrganizationId(null);
        audit.recordForLink(link, SetupAuditEventType.LINK_ISSUED, "actor", SetupAuditService.Outcome.SUCCESS, null);
        assertEquals(1, published.size()); assertNull(published.get(0).organizationId());
    }

    @Test public void secondOrganizationOutboxFailurePropagatesToTheLifecycleTransaction() {
        var published = new ArrayList<SetupAuditService.AuditEvent>();
        var audit = new SetupAuditService(row -> {}, () -> "id", () -> 123, event -> {
            if (event.organizationId().equals("org-b")) throw new IllegalStateException("outbox failure");
            published.add(event);
        });
        var link = link(); link.setOrganizationIds(java.util.Set.of("org-a", "org-b"));
        org.junit.Assert.assertThrows(IllegalStateException.class, () -> audit.recordForLink(
                link, SetupAuditEventType.ACTIVATED, null, SetupAuditService.Outcome.SUCCESS, null));
        assertEquals(1, published.size()); assertEquals("org-a", published.get(0).organizationId());
    }

    private static us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink link() {
        var link = new us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink();
        link.setId("link"); link.setRealmId("realm"); link.setTargetProviderInternalId("provider"); return link;
    }

    @Test public void transactionalAuditAndOutboxFailureCannotBeSilentlyIgnored() {
        var published=new ArrayList<SetupAuditService.AuditEvent>();
        var event=new SetupAuditService.AuditEvent("realm","org","link","provider","actor",
                SetupAuditEventType.ACTIVATED,SetupAuditService.Outcome.SUCCESS,null);
        var broken=new SetupAuditService(row->{throw new IllegalStateException("database failure");},()->"id",()->1,published::add);
        org.junit.Assert.assertThrows(IllegalStateException.class,()->broken.record(event));
        org.junit.Assert.assertTrue(published.isEmpty());
        var failOutbox=new SetupAuditService(row->{},()->"id",()->1,e->{throw new IllegalStateException("outbox failure");});
        org.junit.Assert.assertThrows(IllegalStateException.class,()->failOutbox.record(event));
        var audit=new SetupAuditService(row->{},()->"id",()->1,published::add);
        audit.record(event);assertEquals(java.util.List.of(event),published);
    }

    @Test
    public void recordsOnlyBoundedEnumeratedSecurityContext() {
        List<SetupAuditEventEntity> rows = new ArrayList<>();
        SetupAuditService audit = new SetupAuditService(rows::add, () -> "audit-id", () -> 123);

        audit.record(new SetupAuditService.AuditEvent(
                "realm", "org", "link", "provider", "actor",
                SetupAuditEventType.UNTESTED_ACKNOWLEDGED,
                SetupAuditService.Outcome.SUCCESS, null));

        SetupAuditEventEntity row = rows.get(0);
        assertEquals("audit-id", row.getId());
        assertEquals(SetupAuditEventType.UNTESTED_ACKNOWLEDGED.name(), row.getEventType());
        assertEquals(SetupAuditService.Outcome.SUCCESS.name(), row.getOutcome());
        assertEquals(123, row.getCreatedAt());
        assertNull(row.getErrorCategory());
    }
}
