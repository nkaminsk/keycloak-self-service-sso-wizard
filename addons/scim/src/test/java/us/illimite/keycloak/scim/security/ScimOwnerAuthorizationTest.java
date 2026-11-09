package us.illimite.keycloak.scim.security;
import java.lang.reflect.Proxy;
import org.junit.Test;
import static org.junit.Assert.*;
import org.keycloak.services.resources.admin.fgap.*;
import us.illimite.keycloak.scim.rest.ScimApiException;
public class ScimOwnerAuthorizationTest {
 @Test public void bothNativeAuthoritiesAreRequiredSeparately(){
  ScimOwnerAuthorization.require(auth(true,true));
  for(boolean[] flags:new boolean[][]{{false,true},{true,false},{false,false}}){
   var denied=assertThrows(ScimApiException.class,()->ScimOwnerAuthorization.require(auth(flags[0],flags[1])));
   assertEquals(403,denied.getStatus().getStatusCode());
  }
 }
 @Test public void ssoDelegationAloneGrantsNoScimOwnerAuthority(){assertThrows(ScimApiException.class,()->ScimOwnerAuthorization.require(auth(false,false)));assertThrows(ScimApiException.class,()->ScimOwnerAuthorization.require(null));}
 private static AdminPermissionEvaluator auth(boolean realm,boolean users){
  var r=proxy(RealmPermissionEvaluator.class,(p,m,a)->m.getName().equals("canManageRealm")&&realm);
  var u=proxy(UserPermissionEvaluator.class,(p,m,a)->m.getName().equals("canManage")&&users);
  return proxy(AdminPermissionEvaluator.class,(p,m,a)->switch(m.getName()){case "realm"->r;case "users"->u;default->throw new AssertionError("SSO roles or unrelated authority consulted");});
 }
 private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler call){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},call));}
}
