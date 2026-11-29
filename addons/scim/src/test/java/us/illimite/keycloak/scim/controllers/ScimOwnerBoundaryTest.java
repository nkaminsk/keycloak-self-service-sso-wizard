package us.illimite.keycloak.scim.controllers;

import static org.junit.Assert.*;

import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.services.resources.admin.fgap.*;

import us.illimite.keycloak.scim.errors.ScimApiException;
import us.illimite.keycloak.scim.models.api.ScimError;

public class ScimOwnerBoundaryTest {
 @org.junit.BeforeClass public static void runtime(){us.illimite.keycloak.scim.controllers.ScopedScimHttpContractTest.responseRuntime();}
 @org.junit.AfterClass public static void cleanup(){us.illimite.keycloak.scim.controllers.ScopedScimHttpContractTest.restoreRuntime();}
 @Test public void everyDiscoveryAndMutationRejectsMissingNativeAuthorityBeforeBodyAndProviders(){
  for(boolean[] flags:new boolean[][]{{false,true},{true,false},{false,false}}){
   var resource=new ScimAdminResource(session(),auth(flags[0],flags[1]),null);
   assertEquals(403,resource.access().getStatus());assertEquals(403,resource.organizations(0,100,null).getStatus());assertEquals(403,resource.providers("org",0,100,null).getStatus());
   var scoped=resource.scoped("org");assertEquals(403,scoped.list(0,100).getStatus());
   assertEquals(403,scoped.create(new InputStream(){public int read(){throw new AssertionError("Unauthorized request body read");}}).getStatus());
   assertEquals(403,resource.realmProviders(0,100,null).getStatus());
   var realmWide=resource.realmScoped();assertEquals(403,realmWide.list(0,100).getStatus());
   assertEquals(403,realmWide.create(new InputStream(){public int read(){throw new AssertionError("Unauthorized request body read");}}).getStatus());
  }
 }
 @Test public void ownerRateEnvelopeIsSafeAndUncacheable(){var response=ScimAdminResource.failure(new ScimApiException("rate_limit_exceeded","untrusted-secret",jakarta.ws.rs.core.Response.Status.TOO_MANY_REQUESTS.getStatusCode()),"correlation");assertEquals(429,response.getStatus());assertEquals("60",response.getHeaderString("Retry-After"));assertEquals("no-store",response.getHeaderString("Cache-Control"));assertFalse(response.getEntity().toString().contains("untrusted-secret"));}
 @Test public void groupsOnlyOwnerErrorExplainsTheRequiredUsersScope(){
  var response=ScimAdminResource.failure(new ScimApiException("users_required_for_groups","untrusted-secret",jakarta.ws.rs.core.Response.Status.BAD_REQUEST.getStatusCode()),"correlation");
  assertEquals(400,response.getStatus());
  var error=(ScimError)response.getEntity();
  assertEquals("Users must be allowed because group members must be users owned by this connection",error.errorDescription());
 }
 private static KeycloakSession session(){var tx=proxy(KeycloakTransactionManager.class,(p,m,a)->null);return proxy(KeycloakSession.class,(p,m,a)->{if(m.getName().equals("getTransactionManager"))return tx;throw new AssertionError("Denied native provider touched: "+m.getName());});}
 private static AdminPermissionEvaluator auth(boolean realm,boolean users){var r=proxy(RealmPermissionEvaluator.class,(p,m,a)->realm);var u=proxy(UserPermissionEvaluator.class,(p,m,a)->users);return proxy(AdminPermissionEvaluator.class,(p,m,a)->switch(m.getName()){case "realm"->r;case "users"->u;default->throw new AssertionError(m.getName());});}
 private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},call));}
}
