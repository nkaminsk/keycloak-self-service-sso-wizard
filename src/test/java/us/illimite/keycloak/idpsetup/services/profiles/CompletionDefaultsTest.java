package us.illimite.keycloak.idpsetup.services.profiles;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

public class CompletionDefaultsTest {
    private final SetupLinkActor owner = new SetupLinkActor("owner",true,o->false);
    private void save(SetupProfileService service, String support, String back) {
        service.setSettings(owner,Set.of(),null,null,true,support,true,back);
    }
    @Test public void defaultsInheritIndependentlyAndFreezeInGenericAndProfileSnapshots() {
        try(var db=new InstanceProfilesTest.Database()) {
            save(db.instance(),"https://support.example/help","https://app.example/done");
            assertNull(db.instance().settings(owner).inheritedSupportUrl());
            var settings=db.service("a").settings(owner);
            assertNull(settings.supportUrl());
            assertEquals("https://support.example/help",settings.inheritedSupportUrl());
            assertEquals("https://app.example/done",settings.inheritedReturnUrl());
            assertEquals(Set.of("https://support.example","https://app.example"),settings.effectiveCompletionOrigins());
            var frozen=db.service("a").resolve(owner,null,null,null,null,null,null);
            assertEquals("https://support.example/help",frozen.policy().completion().supportUrl());
            save(db.service("a"),"https://local.example/help",null);
            var next=db.service("a").resolve(owner,null,null,null,null,null,null);
            assertEquals("https://local.example/help",next.policy().completion().supportUrl());
            assertEquals("https://app.example/done",next.policy().completion().returnUrl());
            assertNotEquals(frozen.policyHash(),next.policyHash());
            assertEquals("https://support.example/help",frozen.policy().completion().supportUrl());
            var json=SetupPolicy.generic().canonicalJson().replace("\"supportUrl\":null","\"supportUrl\":\"https://support.example/profile\"");
            var profile=db.service("a").create(owner,"Explicit",json);
            var preview=db.service("a").resolve(owner,null,profile.id(),null,null,null,null);
            assertEquals("https://support.example/profile",preview.policy().completion().supportUrl());
            assertEquals("https://app.example/done",preview.policy().completion().returnUrl());
            assertNull(db.service("a").getOwner(owner,profile.id()).policy().completion().returnUrl());
            save(db.instance(),null,null);
            assertNull(db.service("b").safeCompletion(frozen.policy()).supportUrl());
            assertNull(db.service("a").safeCompletion(next.policy()).returnUrl());
            assertEquals("https://local.example/help",db.service("a").safeCompletion(next.policy()).supportUrl());
            save(db.service("a"),null,null);
            assertNull(db.service("a").safeCompletion(next.policy()).supportUrl());
        }
    }
    @Test public void omittedValuesPersistNullClearsAndInvalidWritesAreAtomic() {
        try(var db=new InstanceProfilesTest.Database()) {
            var service=db.service("a");
            save(service,"https://help.example/guide","https://app.example/done");
            service.setSettings(owner,Set.of("https://legacy.example"),null,null,false,null,false,null);
            assertEquals("https://help.example/guide",service.settings(owner).supportUrl());
            service.setSettings(owner,Set.of("https://legacy.example"),null,null,true,null,false,null);
            assertNull(service.settings(owner).supportUrl());
            assertEquals("https://app.example/done",service.settings(owner).returnUrl());
            var before=new HashMap<>(db.attributes.get("a"));
            for(String invalid:List.of("http://help.example/x","//help.example/x","https://user@help.example/x","https://help.example/x?q=1","https://help.example/x#frag","https://help.example/a/../b","https://help.example/%0a","https://help.example:0/x","")) {
                assertThrows(invalid,IllegalArgumentException.class,()->save(service,"https://valid.example/help",invalid));
                assertEquals(before,db.attributes.get("a"));
            }
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->service.setSettings(owner,Set.of(),"missing",1,true,"https://valid.example/help",true,null));
            assertEquals(before,db.attributes.get("a"));
            var delegate=new SetupLinkActor("delegate",false,o->true);
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->service.setSettings(delegate,Set.of(),null,null,true,null,true,null));
            db.instanceAuthority=false;
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->save(db.instance(),null,null));
            assertFalse(db.attributes.get("master-id").containsKey("idpSetup.instanceSupportUrl"));
        }
    }
    @Test public void unapprovedCustomProfileOriginsRemainRejectedAndLegacyApprovalKeepsOldLinksUsable() {
        try(var db=new InstanceProfilesTest.Database()) {
            save(db.instance(),"https://help.example/guide",null);
            var service=db.service("a");
            var frozen=service.resolve(owner,null,null,null,null,null,null);
            var bad=SetupPolicy.generic().canonicalJson().replace("\"supportUrl\":null","\"supportUrl\":\"https://evil.example/help\"");
            assertThrows(IllegalArgumentException.class,()->service.create(owner,"Bad",bad));
            service.setCompletionOrigins(owner,Set.of("https://help.example"));
            save(db.instance(),null,null);
            assertEquals("https://help.example/guide",service.safeCompletion(frozen.policy()).supportUrl());
        }
    }
    @Test public void selectedDefaultIsValidatedAgainstProposedOriginsBeforeAnyWrites() {
        try(var db=new InstanceProfilesTest.Database()) {
            var service=db.service("a");
            save(service,"https://help.example/guide",null);
            var json=SetupPolicy.generic().canonicalJson().replace("\"supportUrl\":null","\"supportUrl\":\"https://help.example/custom\"");
            var profile=service.create(owner,"Help",json);
            var before=new HashMap<>(db.attributes.get("a"));
            assertThrows(IllegalArgumentException.class,()->service.setSettings(owner,Set.of(),profile.id(),1,true,null,true,null));
            assertEquals(before,db.attributes.get("a"));
            service.setSettings(owner,Set.of("https://help.example"),profile.id(),1,true,null,true,null);
            assertEquals(profile.id(),service.settings(owner).defaultProfileId());
            assertNull(service.settings(owner).supportUrl());
            assertEquals("https://help.example/custom",service.resolve(owner,null,null,null,null,null,null).policy().completion().supportUrl());
        }
    }
}
