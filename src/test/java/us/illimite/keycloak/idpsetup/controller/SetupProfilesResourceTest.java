package us.illimite.keycloak.idpsetup.controller;

import static org.junit.Assert.*;
import java.io.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class SetupProfilesResourceTest {
    private static SetupProfilesResource denied() {
        return new SetupProfilesResource(null, () -> { throw new SetupLinkActor.AccessDeniedException("Denied"); },
                action -> action.get(), null);
    }
    @Test public void reauthorizesEveryReadBeforePersistenceOrInput() {
        var resource = denied();
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.list("org", false, null, null, 0, 50));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.get("profile"));
        assertThrows(SetupLinkActor.AccessDeniedException.class, resource::settings);
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.preview("profile", unreadable()));
    }
    @Test public void reauthorizesEveryMutationBeforeParsingOrPersistence() {
        var resource = denied();
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.create(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.update("profile", unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.settings(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.mappingFields(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class, () -> resource.upload(unreadable()));
    }
    @Test public void instanceManagementRequiresNativeFullMasterOnEveryOperationEvenForRealmOwners() {
        boolean[] master={false};
        var resource=new SetupProfilesResource(null,()->new SetupLinkActor("owner",true,org->false),
                action->action.get(),null,true,()->master[0]);
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.list(null,false,null,null,0,50));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.get("profile"));
        assertThrows(SetupLinkActor.AccessDeniedException.class,resource::settings);
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.create(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.update("profile",unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.settings(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.mappingFields(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.upload(unreadable()));
        assertThrows(SetupLinkActor.AccessDeniedException.class,()->resource.preview("profile",unreadable()));
    }
    @Test public void settingsWriteRejectsDerivedReadOnlyFieldsAndPrivateRecordsCannotBeMarkedShared() {
        var resource=new SetupProfilesResource(null,()->new SetupLinkActor("owner",true,org->false),
                action->action.get(),null);
        for(String json:java.util.List.of(
                "{\"completionOrigins\":[],\"defaultProfileId\":null,\"defaultProfileRevision\":null,\"effectiveCompletionOrigins\":[]}",
                "{\"completionOrigins\":[],\"defaultProfileId\":null,\"defaultProfileRevision\":null,\"inheritedDefaultProfileId\":null}")) {
            var error=assertThrows(us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException.class,
                    ()->resource.settings(new ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
            assertEquals("invalid_profile_request",error.getError());
        }
        var error=assertThrows(us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException.class,
                ()->resource.create(new ByteArrayInputStream("{\"name\":\"Private\",\"scope\":\"INSTANCE\",\"policy\":{}}".getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        assertEquals("invalid_profile_request",error.getError());
    }
    private static InputStream unreadable() { return new InputStream() {
        @Override public int read() { throw new AssertionError("Unauthorized request body was read"); }
    }; }
}
