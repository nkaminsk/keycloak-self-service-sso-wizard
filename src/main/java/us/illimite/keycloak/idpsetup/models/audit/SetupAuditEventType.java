/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.models.audit;

/** Closed vocabulary for security-relevant setup lifecycle events. */
public enum SetupAuditEventType {
    LINK_ISSUED, LINK_EXCHANGED, LINK_REVOKED, LINK_EXPIRED, DRAFT_CREATED,
    TEST_STARTED, TEST_SUCCEEDED, TEST_FAILED, UNTESTED_ACKNOWLEDGED,
    ACTIVATED, CREDENTIALS_ROTATED, MAINTENANCE_COMPLETED, CANCELLED, CLEANED_UP, RECONCILED, FAILED,
    PROVISIONING_ENABLED, PROVISIONING_WITHDRAWN
}
