package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.*;
import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;
import org.junit.*;
import org.keycloak.models.*;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.admin.*;
import org.keycloak.services.resources.admin.fgap.*;

import us.illimite.keycloak.idpsetup.models.api.SetupProfileView;
import us.illimite.keycloak.idpsetup.models.api.SetupProfileSettings;
import us.illimite.keycloak.idpsetup.models.api.WorkspaceAccessResponse;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.security.SetupLinkAuthorization;
import us.illimite.keycloak.idpsetup.services.profiles.InstanceProfilesTest;
import us.illimite.keycloak.idpsetup.services.profiles.SetupProfileService;

public class InstanceProfilesResourceTest {
    @BeforeClass public static void runtime(){SetupIntegrationsResourceTest.responseRuntime();}
    @AfterClass public static void restore(){SetupIntegrationsResourceTest.restoreRuntime();}

    @Test public void customAdministrationRealmCanWriteItsRegistryAndOrdinaryMasterCannot() {
        String previous = System.getProperty("keycloak.admin.realm");
        try {
            System.setProperty("keycloak.admin.realm", "control");
            try (var db = new InstanceProfilesTest.Database("control")) {
                var workspace = workspace(db, db.realm("master-id"), true);
                assertTrue(((WorkspaceAccessResponse) workspace.access().getEntity()).instanceAdmin());
                var profiles = workspace.profiles();
                var created = profiles.create(input("{\"name\":\"Shared\",\"policy\":" + SetupPolicy.generic().canonicalJson() + "}"));
                var view = (SetupProfileView) created.getEntity();
                profiles.settings(input("{\"completionOrigins\":[],\"defaultProfileId\":\"" + view.id()
                        + "\",\"supportUrl\":\"https://trusted.example/help\"}"));
                assertEquals(view.id(), db.realm("master-id").getAttribute(SetupProfileService.INSTANCE_DEFAULT_PROFILE_ATTRIBUTE));
                assertNull(db.realm("ordinary-master-id").getAttribute(SetupProfileService.INSTANCE_DEFAULT_PROFILE_ATTRIBUTE));
                assertEquals("https://trusted.example/help", db.service("b").settings(new SetupLinkActor("owner", true, o -> false)).inheritedSupportUrl());
                var tenant = workspace(db, db.realm("ordinary-master-id"), true);
                assertFalse(((WorkspaceAccessResponse) tenant.access().getEntity()).instanceAdmin());
                assertThrows(SetupLinkActor.AccessDeniedException.class, () -> tenant.profiles().create(unreadable()));
                assertThrows(SetupLinkActor.AccessDeniedException.class, () -> tenant.profiles().settings(unreadable()));
            }
        } finally {
            if (previous == null) System.clearProperty("keycloak.admin.realm");
            else System.setProperty("keycloak.admin.realm", previous);
        }
    }

    @Test public void nativeMasterAuthorityPermitsTheWorkspaceCatalogueAndWritesToMasterRegistryOnly() {
        try(var db=new InstanceProfilesTest.Database()) {
            var workspace=workspace(db,true,true);
            assertTrue(((WorkspaceAccessResponse)workspace.access().getEntity()).instanceAdmin());
            var profiles=workspace.profiles();
            var policy=SetupPolicy.generic().canonicalJson();
            var created=profiles.create(input("{\"name\":\"Shared API\",\"policy\":"+policy+"}"));
            assertEquals(201,created.getStatus());
            var view=(SetupProfileView)created.getEntity();
            assertEquals("INSTANCE",view.scope());
            assertEquals(view.id(),db.service("b").list(new SetupLinkActor("owner",true,o->false),null,false,0,10).get(0).id());
            assertEquals("INSTANCE",((SetupProfileView)profiles.get(view.id()).getEntity()).scope());
            assertEquals(204,profiles.settings(input("{\"completionOrigins\":[\"https://shared.example\"],\"defaultProfileId\":\""+view.id()+"\",\"defaultProfileRevision\":1}")).getStatus());
            var settings=(SetupProfileSettings)profiles.settings().getEntity();
            assertEquals(view.id(),settings.defaultProfileId());assertNull(settings.inheritedDefaultProfileId());
            assertEquals(Set.of("https://shared.example"),settings.effectiveCompletionOrigins());
            assertNull(db.realm("a").getAttribute(SetupProfileService.DEFAULT_PROFILE_ATTRIBUTE));
            assertEquals(view.id(),db.realm("master-id").getAttribute(SetupProfileService.INSTANCE_DEFAULT_PROFILE_ATTRIBUTE));
            var updated=profiles.update(view.id(),input("{\"name\":\"Updated API\",\"policy\":"+policy+",\"expectedVersion\":"+view.version()+",\"enabled\":true}"));
            assertEquals(2,((SetupProfileView)updated.getEntity()).revision());
        }
    }

    @Test public void neitherRealmOwnerNorLimitedMasterTokenCanUseAnyInstanceManagementOperation() {
        try(var db=new InstanceProfilesTest.Database()) {
            for(boolean master:List.of(false,true)) {
                var workspace=workspace(db,master,false);
                assertFalse(((WorkspaceAccessResponse)workspace.access().getEntity()).instanceAdmin());
                var profiles=workspace.profiles();
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.list(null,false,null,null,0,50));
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.get("id"));
                assertThrows(SetupLinkActor.AccessDeniedException.class,profiles::settings);
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.create(unreadable()));
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.update("id",unreadable()));
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.settings(unreadable()));
                assertThrows(SetupLinkActor.AccessDeniedException.class,()->profiles.upload(unreadable()));
            }
        }
    }
    @Test public void completionUrlsRoundTripPreserveOmissionsClearNullAndRejectInvalidWritesAtomically() {
        try(var db=new InstanceProfilesTest.Database()) {
            var profiles=workspace(db,true,true).profiles();
            String base="\"completionOrigins\":[],\"defaultProfileId\":null,\"defaultProfileRevision\":null";
            assertEquals(204,profiles.settings(input("{"+base+",\"supportUrl\":\"https://help.example/guide\",\"returnUrl\":\"https://app.example/done\"}")).getStatus());
            var settings=(SetupProfileSettings)profiles.settings().getEntity();
            assertEquals("https://help.example/guide",settings.supportUrl());
            assertEquals("https://app.example/done",settings.returnUrl());
            assertNull(settings.inheritedSupportUrl());
            assertEquals(204,profiles.settings(input("{"+base+"}")).getStatus());
            assertEquals(settings,profiles.settings().getEntity());
            for(String invalid:List.of("true","42","[]","{}","\"http://bad.example\"","\"https://bad.example/#frag\"")) {
                assertThrows(us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException.class,
                        ()->profiles.settings(input("{"+base+",\"supportUrl\":null,\"returnUrl\":"+invalid+"}")));
                assertEquals(settings,profiles.settings().getEntity());
            }
            for(String derived:List.of("inheritedSupportUrl","inheritedReturnUrl")) {
                assertThrows(us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException.class,
                        ()->profiles.settings(input("{"+base+",\""+derived+"\":null}")));
            }
            assertEquals(204,profiles.settings(input("{"+base+",\"supportUrl\":null}")).getStatus());
            var cleared=(SetupProfileSettings)profiles.settings().getEntity();
            assertNull(cleared.supportUrl());
            assertEquals(settings.returnUrl(),cleared.returnUrl());
            assertNull(db.realm("a").getAttribute("idpSetup.supportUrl"));
        }
    }
    private static SetupWorkspaceResource workspace(InstanceProfilesTest.Database db,boolean master,boolean full) {
        return workspace(db, master ? db.realm("master-id") : db.realm("a"), full);
    }
    private static SetupWorkspaceResource workspace(InstanceProfilesTest.Database db,RealmModel realm,boolean full) {
        var session=db.session("a");
        var user=proxy(UserModel.class,(p,m,a)->m.getName().equals("getId")?"owner":null);
        var auth=new AdminAuth(realm,new AccessToken(),user,null){
            @Override public boolean hasRealmRole(String role){return full&&"admin".equals(role);}
        };
        var realmPermissions=proxy(RealmPermissionEvaluator.class,(p,m,a)->true);
        var permissions=proxy(AdminPermissionEvaluator.class,(p,m,a)->switch(m.getName()) {
            case "adminAuth"->auth;case "realm"->realmPermissions;case "orgs"->null;default->null;
        });
        return new SetupWorkspaceResource(session,permissions,Supplier::get,
                ()->new SetupLinkAuthorization(permissions,db.realm("a")).actorForManage(),new TestAudit());
    }
    private static final class TestAudit extends AdminEventBuilder {
        TestAudit(){super(null,null,null,"test",event());}
        private static org.keycloak.events.admin.AdminEvent event(){var event=new org.keycloak.events.admin.AdminEvent();event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());return event;}
        @Override protected AdminEventBuilder updateStore(KeycloakSession session){return this;}
        @Override protected AdminEventBuilder addListeners(KeycloakSession session){return this;}
        @Override public AdminEventBuilder clone(KeycloakSession session){return this;}
        @Override public void success(){}
    }
    private static InputStream input(String value){return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));}
    private static InputStream unreadable(){return new InputStream(){public int read(){throw new AssertionError("Unauthorized body read");}};}
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,InvocationHandler handler){return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);}
}
