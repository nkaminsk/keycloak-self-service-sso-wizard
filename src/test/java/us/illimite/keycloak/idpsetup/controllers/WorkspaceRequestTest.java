package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;

public class WorkspaceRequestTest {
    @Test public void pagingDefaultsAreBoundedAndInvalidWindowsAreRejected() {
        assertEquals(20, WorkspaceRequest.page(null, null).max());
        assertEquals(0, WorkspaceRequest.page(null, null).first());
        assertEquals(100, WorkspaceRequest.page(1000, 100).max());
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.page(-1, 20));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.page(0, 0));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.page(0, 101));
    }
    @Test public void enumFiltersCannotTurnIntoArbitraryPredicates() {
        assertEquals("OPEN", WorkspaceRequest.status(null));
        assertEquals("ALL", WorkspaceRequest.status("ALL"));
        assertEquals("ATTENTION", WorkspaceRequest.status("ATTENTION"));
        assertEquals("TEST_SUCCEEDED", WorkspaceRequest.status("TEST_SUCCEEDED"));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.status("NOT_A_STATUS"));
        assertEquals("DENIED", WorkspaceRequest.outcome("DENIED"));
        assertNull(WorkspaceRequest.outcome(null));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.outcome("ACTIVE"));
    }
    @Test public void identifiersAndSearchHaveExplicitInputBounds() {
        assertEquals("Acme %", WorkspaceRequest.search(" Acme % "));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.search("x".repeat(201)));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.search("Acme\n"));
        assertEquals("org-custom", WorkspaceRequest.id("org-custom", 255));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.id(" ", 36));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.id("x".repeat(37), 36));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.id("a b", 255));
        assertThrows(IdentityProviderSetupException.class, () -> WorkspaceRequest.linkScope("org", true));
    }
}
