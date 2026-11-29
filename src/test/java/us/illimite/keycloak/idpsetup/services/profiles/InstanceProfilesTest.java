package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.util.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import javax.imageio.ImageIO;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.userprofile.UserProfileProvider;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.representations.userprofile.config.UPAttribute;

import us.illimite.keycloak.idpsetup.models.api.SetupProfileSummary;
import us.illimite.keycloak.idpsetup.models.db.SetupBrandAssetEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileRevisionEntity;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

/** These tests exercise real service resolution, JPA predicates, revisions and assets. */
public class InstanceProfilesTest {
    private final SetupLinkActor owner = new SetupLinkActor("owner",true,o->false);
    private final SetupLinkActor issuer = new SetupLinkActor("issuer",false,o->true);

    @Test public void customAdministrationRegistryOwnsSharedDefaultsCompletionAndAssets() throws Exception {
        String previous = System.getProperty("keycloak.admin.realm");
        try {
            System.setProperty("keycloak.admin.realm", "control");
            try (var db = new Database("control")) {
                var instance = db.instance();
                var shared = instance.create(owner, "Shared", SetupPolicy.generic().canonicalJson());
                instance.setDefault(owner, shared.id(), null);
                db.attributes.computeIfAbsent("master-id", key -> new HashMap<>())
                        .put(SetupProfileService.INSTANCE_RETURN_URL_ATTRIBUTE, "https://trusted.example/done");
                db.attributes.computeIfAbsent("ordinary-master-id", key -> new HashMap<>())
                        .put(SetupProfileService.INSTANCE_RETURN_URL_ATTRIBUTE, "https://tenant.example/done");
                assertEquals(shared.id(), db.service("a").resolve(owner, null, null, null, null, null, null).profileId());
                assertEquals("https://trusted.example/done", db.service("a").resolve(owner, null, null, null, null, null, null)
                        .policy().completion().returnUrl());
                var image = new BufferedImage(2, 2, BufferedImage.TYPE_INT_RGB);
                var bytes = new ByteArrayOutputStream(); ImageIO.write(image, "png", bytes);
                var asset = instance.uploadAsset(owner, bytes.toByteArray());
                assertEquals(2, db.service("a").publicAsset(asset.id()).width());
                var tenantInstance = new SetupProfileService(db.session("ordinary-master-id"),
                        db.realm("ordinary-master-id"), true, () -> true);
                assertThrows(SetupLinkActor.AccessDeniedException.class,
                        () -> tenantInstance.create(owner, "Forbidden", SetupPolicy.generic().canonicalJson()));
            }
        } finally {
            if (previous == null) System.clearProperty("keycloak.admin.realm");
            else System.setProperty("keycloak.admin.realm", previous);
        }
    }

    @Test public void twoRealmsReuseOneSharedDefaultAndOldInvitationsKeepTheirRevision() {
        try(var db=new Database()) {
            var shared=db.instance().create(owner,"Shared",SetupPolicy.generic().canonicalJson());
            db.instance().setDefault(owner,shared.id(),null);
            var first=db.service("a").resolve(owner,null,null,null,null,null,null);
            var second=db.service("b").resolve(owner,null,null,null,null,null,null);
            assertEquals(shared.id(),first.profileId()); assertEquals(shared.id(),second.profileId());
            assertEquals("INSTANCE",db.service("a").list(owner,null,false,0,10).get(0).scope());
            assertEquals("INSTANCE",db.service("b").getOwner(owner,shared.id()).scope());
            assertEquals(1,db.em.createQuery("select count(p) from SetupProfileEntity p",Long.class).getSingleResult().longValue());
            var changed=SetupPolicy.generic().narrow(Set.of(SetupPolicy.Protocol.oidc),3600,true);
            var updated=db.instance().update(owner,shared.id(),shared.version(),"Shared next",true,changed.canonicalJson());
            assertEquals(2,db.service("a").resolve(owner,null,null,null,null,null,null).profileRevision());
            assertEquals(1,first.profileRevision()); assertFalse(first.policy().requireTwoSuccessfulTests());
            assertTrue(db.service("b").resolve(owner,null,null,null,null,null,null).policy().requireTwoSuccessfulTests());
            assertThrows(SetupProfileService.StaleProfileException.class,()->db.instance().update(owner,shared.id(),shared.version(),"stale",true,changed.canonicalJson()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").resolve(owner,null,shared.id(),1,null,null,null));
            db.instance().update(owner,shared.id(),updated.version(),"Disabled",false,changed.canonicalJson());
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").resolve(owner,null,null,null,null,null,null));
            assertTrue(db.service("a").list(owner,null,true,0,100).isEmpty());
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").getOwner(owner,shared.id()));
            db.service("a").validateSnapshot(first.policy(),true);
        }
    }

    @Test public void explicitAndRealmDefaultsOverrideInstanceAndSharedRealmDefaultsFollowLatest() {
        try(var db=new Database()) {
            var shared=db.instance().create(owner,"Shared",SetupPolicy.generic().canonicalJson());
            db.instance().setDefault(owner,shared.id(),null);
            var local=db.service("a").create(owner,"Local",SetupPolicy.generic().canonicalJson());
            db.service("a").setDefault(owner,local.id(),1);
            assertEquals(local.id(),db.service("a").resolve(owner,null,null,null,null,null,null).profileId());
            assertEquals(shared.id(),db.service("a").resolve(owner,null,shared.id(),null,null,null,null).profileId());
            db.service("a").setDefault(owner,shared.id(),1);
            db.instance().update(owner,shared.id(),shared.version(),"Next",true,SetupPolicy.generic().canonicalJson());
            assertEquals(2,db.service("a").resolve(owner,null,null,null,null,null,null).profileRevision());
            assertEquals(Integer.valueOf(2),db.service("a").settings(owner).inheritedDefaultProfileRevision());
            assertEquals("Next",db.service("a").settings(owner).inheritedDefaultProfileName());
            db.service("a").setDefault(owner,null,null); db.instance().setDefault(owner,null,null);
            assertNull(db.service("a").resolve(owner,null,null,null,null,null,null).profileId());
        }
    }

    @Test public void sharedReadsNeverExposePrivateMasterOrForeignRecordsAndRealmWritesCannotChangeShared() {
        try(var db=new Database()) {
            var shared=db.instance().create(owner,"Shared",SetupPolicy.generic().canonicalJson());
            var masterLocal=db.service("master-id").create(owner,"Private master",SetupPolicy.generic().canonicalJson());
            var other=db.service("b").create(owner,"Private B",SetupPolicy.generic().canonicalJson());
            assertEquals(List.of(shared.id()),db.service("a").list(issuer,"org-a",false,0,10).stream().map(SetupProfileSummary::id).toList());
            assertEquals(shared.id(),db.service("a").resolve(issuer,"org-a",shared.id(),null,null,null,null).profileId());
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->db.service("a").resolve(issuer,null,shared.id(),null,null,null,null));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").getOwner(owner,masterLocal.id()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").getOwner(owner,other.id()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.instance().getOwner(owner,masterLocal.id()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").update(owner,shared.id(),shared.version(),"No",true,SetupPolicy.generic().canonicalJson()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("master-id").update(owner,shared.id(),shared.version(),"No",true,SetupPolicy.generic().canonicalJson()));
            db.instanceAuthority=false;
            var denied=db.instance();
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.create(owner,"No",SetupPolicy.generic().canonicalJson()));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.getOwner(owner,shared.id()));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.list(owner,null,false,0,10));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.update(owner,shared.id(),shared.version(),"No",true,SetupPolicy.generic().canonicalJson()));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.settings(owner));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.setDefault(owner,null,null));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.setCompletionOrigins(owner,Set.of()));
            assertThrows(SetupLinkActor.AccessDeniedException.class,()->denied.uploadAsset(owner,new byte[0]));
        }
    }

    @Test public void completionApprovalIsSharedOnceAndRealmApprovalSurvivesInstanceRevocation() {
        try(var db=new Database()) {
            db.instance().setCompletionOrigins(owner,Set.of("https://support.example"));
            var generic=SetupPolicy.generic();
            var policy=new SetupPolicy(1,generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),
                    generic.defaultTtlSeconds(),generic.maxTtlSeconds(),false,true,generic.mappings(),generic.branding(),
                    new SetupPolicy.Completion("https://support.example/help",null),Set.of(),generic.domains());
            var profile=db.instance().create(owner,"Support",policy.canonicalJson());
            db.instance().setDefault(owner,profile.id(),null);
            var oldA=db.service("a").resolve(owner,null,null,null,null,null,null);
            var oldB=db.service("b").resolve(owner,null,null,null,null,null,null);
            assertEquals(Set.of("https://support.example"),db.service("a").settings(owner).effectiveCompletionOrigins());
            assertTrue(db.service("a").settings(owner).completionOrigins().isEmpty());
            db.service("a").setCompletionOrigins(owner,Set.of("https://support.example"));
            db.instance().setCompletionOrigins(owner,Set.of());
            assertEquals("https://support.example/help",db.service("a").safeCompletion(oldA.policy()).supportUrl());
            assertNull(db.service("b").safeCompletion(oldB.policy()).supportUrl());
            assertEquals(profile.id(),db.service("a").resolve(owner,null,null,null,null,null,null).profileId());
            assertThrows(IllegalArgumentException.class,()->db.service("b").resolve(owner,null,null,null,null,null,null));
        }
    }

    @Test public void ordinaryMasterDefaultsDoNotBecomeInstanceDefaultsAndMissingSharedDefaultsDoNotFallBack() {
        try(var db=new Database()) {
            var local=db.service("master-id").create(owner,"Master local",SetupPolicy.generic().canonicalJson());
            db.service("master-id").setDefault(owner,local.id(),1);
            assertNull(db.service("a").resolve(owner,null,null,null,null,null,null).profileId());
            db.realm("master-id").setAttribute(SetupProfileService.INSTANCE_DEFAULT_PROFILE_ATTRIBUTE,local.id());
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").resolve(owner,null,null,null,null,null,null));
            db.realm("master-id").setAttribute(SetupProfileService.INSTANCE_DEFAULT_PROFILE_ATTRIBUTE,UUID.randomUUID().toString());
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("b").resolve(owner,null,null,null,null,null,null));
        }
    }

    @Test public void combinedCataloguePaginatesInDatabaseAndSharedDisabledRowsRemainHidden() {
        try(var db=new Database()) {
            for(int i=0;i<8;i++) {
                db.instance().create(owner,"Shared "+i,SetupPolicy.generic().canonicalJson());
                db.service("a").create(owner,"Local "+i,SetupPolicy.generic().canonicalJson());
                db.service("b").create(owner,"Foreign "+i,SetupPolicy.generic().canonicalJson());
            }
            db.em.clear(); db.factory.getStatistics().clear();
            var page=db.service("a").list(owner,null,true,3,4);
            assertEquals(4,page.size());
            assertEquals("Only the requested page may be loaded",4,db.factory.getStatistics().getEntityLoadCount());
            assertEquals(16,db.service("a").list(owner,null,true,0,100).size());
            var allLocal = db.service("a").list(owner,null,true,0,100,"local",null);
            var firstLocal = db.service("a").list(owner,null,true,0,3,"LOCAL",null);
            assertEquals(allLocal.subList(0,3), firstLocal);
            assertEquals(allLocal.subList(3,6), db.service("a").list(owner,null,true,0,3,"local",firstLocal.get(2).id()));
            assertTrue(db.service("a").list(owner,null,true,0,20,"%",null).isEmpty());
            String foreign = db.service("b").list(owner,null,true,0,1,"Foreign",null).get(0).id();
            assertThrows(SetupProfileService.ProfileNotFoundException.class,
                    () -> db.service("a").list(owner,null,true,0,3,null,foreign));
            assertEquals(8,db.instance().list(owner,null,true,0,100).size());
        }
    }

    @Test public void sharedPublicationDefersRequiredNativeFieldsAndApprovalToEachDestinationRealm() {
        try(var db=new Database()) {
            db.nativeAttributes.put("a",Set.of("department"));
            db.realm("a").setAttribute(RealmMappingFields.ATTRIBUTE,"department");
            var generic=SetupPolicy.generic(); var mappings=new ArrayList<>(generic.mappings());
            mappings.add(new SetupPolicy.MappingRule("department", "Department", "department", true, true,
                    Map.of(SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "department"),
                            SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "department"))));
            var policy=new SetupPolicy(1,generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),generic.defaultTtlSeconds(),generic.maxTtlSeconds(),false,true,mappings,generic.branding(),generic.completion(),Set.of(),generic.domains());
            var shared=db.instance().create(owner,"Department",policy.canonicalJson());
            var snapshot=db.service("a").resolve(owner,null,shared.id(),null,null,null,null);
            assertThrows(IllegalArgumentException.class,()->db.service("b").resolve(owner,null,shared.id(),null,null,null,null));
            db.nativeAttributes.put("a",Set.of());
            assertThrows(IllegalArgumentException.class,()->db.service("a").validateSnapshot(snapshot.policy(),true));
            assertThrows(IllegalArgumentException.class,()->db.service("b").create(owner,"Local incompatible",policy.canonicalJson()));
        }
    }

    @Test public void updateProfilesKeepTheirExistingNativeMappingsWithoutCreateApproval() {
        try (var db = new Database()) {
            db.nativeAttributes.put("a", Set.of("department", "employeeId"));
            db.realm("a").setAttribute(RealmMappingFields.ATTRIBUTE, "employeeId");
            var base = SetupPolicy.generic();
            for (boolean required : List.of(false, true)) {
                var rule = new SetupPolicy.MappingRule("department", "Department", "department", required, true,
                        Map.of(SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "department"),
                                SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "department")));
                var policy = new SetupPolicy(1, base.allowedProtocols(), base.allowedProviderIds(), base.allowedOidcAuthMethods(),
                        base.defaultTtlSeconds(), base.maxTtlSeconds(), true, true, List.of(rule), base.branding(), base.completion(),
                        base.maintenanceCapabilities(), base.domains());
                var profile = db.service("a").create(owner, "Existing update " + required, policy.canonicalJson());
                for (var purpose : List.of(us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose.MAINTAIN,
                        us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose.ROTATE_CREDENTIALS)) {
                    var effective = db.service("a").resolveOrganizations(owner, Set.of(), profile.id(), null, null, null, null, purpose);
                    assertEquals(List.of(rule), effective.policy().mappings());
                    assertTrue(effective.policy().additionalMappings().isEmpty());
                }
                if (required) assertThrows(RealmMappingFields.RequiredFieldUnavailable.class,
                        () -> db.service("a").resolve(owner, null, profile.id(), null, null, null, null));
                else assertTrue(db.service("a").resolve(owner, null, profile.id(), null, null, null, null).policy().mappings().isEmpty());
            }
        }
    }

    @Test public void onlyExplicitSharedSanitizedBrandingIsAvailableInAnotherRealm() throws Exception {
        try(var db=new Database()) {
            var bytes=new ByteArrayOutputStream(); ImageIO.write(new BufferedImage(6,4,BufferedImage.TYPE_INT_ARGB),"png",bytes);
            var shared=db.instance().uploadAsset(owner,bytes.toByteArray());
            var masterLocal=db.service("master-id").uploadAsset(owner,bytes.toByteArray());
            var foreign=db.service("b").uploadAsset(owner,bytes.toByteArray());
            assertEquals(6,db.service("a").publicAsset(shared.id()).width());
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").publicAsset(masterLocal.id()));
            assertThrows(SetupProfileService.ProfileNotFoundException.class,()->db.service("a").publicAsset(foreign.id()));
            var generic=SetupPolicy.generic();
            var policy=new SetupPolicy(1,generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),generic.defaultTtlSeconds(),generic.maxTtlSeconds(),false,true,generic.mappings(),new SetupPolicy.Branding("Shared",shared.id(),"#006D77"),generic.completion(),Set.of(),generic.domains());
            var profile=db.instance().create(owner,"Branded",policy.canonicalJson());
            assertEquals(shared.id(),db.service("a").resolve(owner,null,profile.id(),null,null,null,null).policy().branding().logoAssetId());
            var privateBrand=new SetupPolicy(1,generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),generic.defaultTtlSeconds(),generic.maxTtlSeconds(),false,true,generic.mappings(),new SetupPolicy.Branding("Private",masterLocal.id(),"#006D77"),generic.completion(),Set.of(),generic.domains());
            assertThrows(IllegalArgumentException.class,()->db.instance().create(owner,"Leak",privateBrand.canonicalJson()));
        }
    }

    public static final class Database implements AutoCloseable {
        final org.hibernate.service.ServiceRegistry registry=new StandardServiceRegistryBuilder().applySettings(Map.of(
                "hibernate.connection.driver_class","org.h2.Driver","hibernate.connection.url","jdbc:h2:mem:profiles-"+UUID.randomUUID(),
                "hibernate.hbm2ddl.auto","create-drop","hibernate.generate_statistics","true")).build();
        final org.hibernate.SessionFactory factory=new MetadataSources(registry).addAnnotatedClass(SetupProfileEntity.class)
                .addAnnotatedClass(SetupProfileRevisionEntity.class).addAnnotatedClass(SetupBrandAssetEntity.class).buildMetadata().buildSessionFactory();
        final jakarta.persistence.EntityManager em=factory.createEntityManager();
        final Map<String,Map<String,String>> attributes=new HashMap<>();
        final Map<String,Set<String>> nativeAttributes=new HashMap<>();
        boolean instanceAuthority=true;
        final String adminRealmName;
        public Database(){this("master");}
        public Database(String adminRealmName){this.adminRealmName=adminRealmName;em.getTransaction().begin();}
        public RealmModel realm(String id){return InstanceProfileSettingsTest.realm(id,attributes.computeIfAbsent(id,k->new HashMap<>()),
                id.equals("master-id") ? adminRealmName : id.equals("ordinary-master-id") ? "master" : id);}
        public SetupProfileService service(String id){return new SetupProfileService(session(id),realm(id));}
        public SetupProfileService instance(){return new SetupProfileService(session("master-id"),realm("master-id"),true,()->instanceAuthority);}
        public KeycloakSession session(String id) {
            var context=InstanceProfileSettingsTest.proxy(KeycloakContext.class,(p,m,a)->m.getName().equals("getRealm")?realm(id):null);
            var realms=InstanceProfileSettingsTest.proxy(RealmProvider.class,(p,m,a)-> {
                if (!m.getName().equals("getRealmByName")) return null;
                if (adminRealmName.equals(a[0])) return realm("master-id");
                return "master".equals(a[0]) ? realm("ordinary-master-id") : null;
            });
            var jpa=InstanceProfileSettingsTest.proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class,(p,m,a)->em);
            var profiles=InstanceProfileSettingsTest.proxy(UserProfileProvider.class,(p,m,a)->{
                var config=new UPConfig(); var fields=new ArrayList<UPAttribute>();
                for(String name:nativeAttributes.getOrDefault(id,Set.of())){var field=new UPAttribute();field.setName(name);fields.add(field);} config.setAttributes(fields);return config;
            });
            var organizations=InstanceProfileSettingsTest.proxy(org.keycloak.organization.OrganizationProvider.class,(p,m,a)->
                    InstanceProfileSettingsTest.proxy(OrganizationModel.class,(p2,m2,a2)->switch(m2.getName()){case "getId"->a[0];case "isEnabled"->true;default->null;}));
            return InstanceProfileSettingsTest.proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
                case "getContext" -> context; case "realms" -> realms;
                case "getProvider" -> a[0]==org.keycloak.connections.jpa.JpaConnectionProvider.class?jpa:a[0]==UserProfileProvider.class?profiles:organizations;
                default -> null;
            });
        }
        public void close(){if(em.getTransaction().isActive())em.getTransaction().rollback();em.close();factory.close();StandardServiceRegistryBuilder.destroy(registry);}
    }
}
