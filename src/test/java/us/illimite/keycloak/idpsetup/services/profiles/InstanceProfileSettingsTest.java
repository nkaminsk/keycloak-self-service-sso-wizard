package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.lang.reflect.*;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Real service/settings behavior with native realm attributes as the persistence boundary. */
public class InstanceProfileSettingsTest {
    @Test public void realmCompletionUsesTheUnionOfInstanceAndRealmApprovalsAndRevokesOldNavigation() {
        var local = new HashMap<String,String>(); var master = new HashMap<String,String>();
        local.put(SetupProfileService.COMPLETION_ORIGINS_ATTRIBUTE,"https://local.example");
        master.put("idpSetup.instanceCompletionOrigins","https://shared.example");
        var service = service(local,master);
        var generic=SetupPolicy.generic();
        var policy=new SetupPolicy(1,generic.allowedProtocols(),generic.allowedProviderIds(),generic.allowedOidcAuthMethods(),
                generic.defaultTtlSeconds(),generic.maxTtlSeconds(),false,true,generic.mappings(),generic.branding(),
                new SetupPolicy.Completion("https://shared.example/help","https://local.example/done"),Set.of(),generic.domains());
        assertEquals("https://shared.example/help",service.safeCompletion(policy).supportUrl());
        assertEquals("https://local.example/done",service.safeCompletion(policy).returnUrl());
        master.clear();
        assertNull(service.safeCompletion(policy).supportUrl());
        assertEquals("https://local.example/done",service.safeCompletion(policy).returnUrl());
        local.put(SetupProfileService.COMPLETION_ORIGINS_ATTRIBUTE,"https://shared.example");
        assertEquals("https://shared.example/help",service.safeCompletion(policy).supportUrl());
    }
    private static SetupProfileService service(Map<String,String> local,Map<String,String> master) {
        RealmModel realm=realm("a",local), registry=realm("master-id",master);
        var realms=proxy(RealmProvider.class,(p,m,a)->m.getName().equals("getRealmByName") ? registry : null);
        var em=proxy(jakarta.persistence.EntityManager.class,(p,m,a)->{throw new AssertionError("Unexpected query");});
        var jpa=proxy(org.keycloak.connections.jpa.JpaConnectionProvider.class,(p,m,a)->em);
        var session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
            case "realms" -> realms;
            case "getProvider" -> a[0]==org.keycloak.connections.jpa.JpaConnectionProvider.class ? jpa : null;
            default -> null;
        });
        return new SetupProfileService(session,realm);
    }
    static RealmModel realm(String id,Map<String,String> attributes) {
        return realm(id, attributes, id.equals("master-id") ? "master" : id);
    }
    static RealmModel realm(String id,Map<String,String> attributes,String name) {
        return proxy(RealmModel.class,(p,m,a)->switch(m.getName()) {
            case "getId" -> id;
            case "getName" -> name;
            case "isOrganizationsEnabled" -> true;
            case "getAttribute" -> attributes.get(a[0]);
            case "setAttribute" -> {attributes.put((String)a[0],(String)a[1]);yield null;}
            case "removeAttribute" -> {attributes.remove(a[0]);yield null;}
            default -> null;
        });
    }
    @SuppressWarnings("unchecked") static <T>T proxy(Class<T> type,InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
}
