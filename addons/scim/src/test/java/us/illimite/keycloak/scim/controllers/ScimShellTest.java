package us.illimite.keycloak.scim.controllers;

import static org.junit.Assert.*;

import org.junit.Test;
import org.keycloak.services.util.ResolveRelative;
import java.net.URI;

public class ScimShellTest {
 @Test public void adminRedirectResolvesAgainstNativeClientRootAtRootPath(){assertNativeRedirect("https://frontend.example/","https://admin.example/","${authAdminUrl}","https://admin.example/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectResolvesAgainstNativeClientRootWithAuthPrefix(){assertNativeRedirect("https://frontend.example/auth/","https://admin.example/auth/","${authAdminUrl}","https://admin.example/auth/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectPreservesAuthPrefixForAbsentNativeRoots(){for(String root:new String[]{null,""})assertNativeRedirect("https://frontend.example/auth/","https://admin.example/auth/",root,"https://frontend.example/auth/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectPreservesAuthPrefixForExplicitOriginRoot(){assertNativeRedirect("https://frontend.example/auth/","https://admin.example/auth/","https://admin.example","https://admin.example/auth/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectResolvesAgainstExplicitMatchingPrefixRoot(){assertNativeRedirect("https://frontend.example/auth/","https://admin.example/auth/","https://admin.example/auth","https://admin.example/auth/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectResolvesAgainstFrontendRoot(){assertNativeRedirect("https://frontend.example/auth/","https://admin.example/auth/","${authBaseUrl}","https://frontend.example/auth/realms/customer/scim-provisioning/admin");}
 @Test public void adminRedirectRejectsUnsupportedRootPathsWithoutRegisteringAnAbsoluteOrigin(){
  for(String root:new String[]{"https://admin.example/elsewhere","https://admin.example/auth/","https://admin.example/auth?query=1","/auth","mailto:admin@example.com","https://admin.example/%61uth"})assertThrows(IllegalArgumentException.class,()->ScimRealmResource.redirectPath(URI.create("https://frontend.example/auth/"),root,"customer"));
 }
 private static void assertNativeRedirect(String frontend,String admin,String root,String expected){
  String registered=ScimRealmResource.redirectPath(URI.create(frontend),ResolveRelative.resolveRootUrl(frontend,admin,root),"customer");
  assertTrue(registered.startsWith("/"));assertFalse(registered.startsWith("//"));assertFalse(registered.contains("://"));
  assertEquals(expected,ResolveRelative.resolveRelativeUri(frontend,admin,root,registered));
  assertEquals(expected+"/*",ResolveRelative.resolveRelativeUri(frontend,admin,root,registered+"/*"));
 }
 @Test public void bootstrapCannotBreakOutOfScript(){String safe=ScimRealmResource.scriptSafe("</script><script>&\u2028\u2029");assertFalse(safe.contains("<"));assertFalse(safe.contains(">"));assertFalse(safe.contains("&"));assertFalse(safe.contains("\u2028"));assertTrue(safe.contains("\\u003C"));}
}
