package us.illimite.keycloak.scim.actions;

import static org.junit.Assert.*;

import org.junit.Test;
import org.keycloak.models.*;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import java.lang.reflect.Proxy;
import java.util.Map;

import us.illimite.keycloak.scim.controllers.ScopedScimHttpContractTest;

public class OrgScimAuthenticationTest {
    @org.junit.BeforeClass public static void runtime(){ScopedScimHttpContractTest.responseRuntime();}
    @org.junit.AfterClass public static void cleanup(){ScopedScimHttpContractTest.restoreRuntime();}
    static <T>T proxy(Class<T> type,Map<String,Object> values){return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->values.containsKey(m.getName())?values.get(m.getName()):m.getReturnType()==boolean.class?false:null));}
    static ClientModel client(boolean enabled,boolean publicClient){return proxy(ClientModel.class,Map.of("getId","client","isEnabled",enabled,"isPublicClient",publicClient,"isServiceAccountsEnabled",true));}
    static UserModel user(String id,String link){return proxy(UserModel.class,Map.of("getId",id,"getServiceAccountClientLink",link,"isEnabled",true));}
    static AccessToken token(String audience){var token=new AccessToken();token.issuer("https://host/realms/r");token.audience(audience);return token;}
    @Test public void deniedPreAuthenticationAdmissionDoesNotTouchHeadersOrNativeProviders(){
        var denial=new jakarta.ws.rs.WebApplicationException(jakarta.ws.rs.core.Response.status(429).build());
        assertSame(denial,assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.authenticate(null,"connection",false,()->{throw denial;})));
    }
    @Test public void exactAudienceAndServiceAccountLinkRequired(){String url="https://host/realms/r/scim-provisioning/connections/c/scim/v2";var service=user("service","client");var auth=new AuthResult(service,null,token(url),client(true,false));OrgScimAuthentication.verifyPrincipal(auth,service,"https://host/realms/r",url);assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.verifyPrincipal(auth,service,"https://host/realms/r",url+"/other"));assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.verifyPrincipal(new AuthResult(user("human","client"),null,token(url),client(true,false)),service,"https://host/realms/r",url));}
    @Test public void publicDisabledAndWrongIssuerRejected(){String url="https://host/scim";var service=user("service","client");for(var client:java.util.List.of(client(false,false),client(true,true))){assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.verifyPrincipal(new AuthResult(service,null,token(url),client),service,"https://host/realms/r",url));}assertThrows(jakarta.ws.rs.WebApplicationException.class,()->OrgScimAuthentication.verifyPrincipal(new AuthResult(service,null,token(url),client(true,false)),service,"https://other/realms/r",url));}

    public static OrgScimAuthentication.Authorized authenticateFixture(KeycloakSession session, String connectionId, boolean discoveryOnly) {
        return OrgScimAuthentication.authenticate(session, connectionId, discoveryOnly, () -> {});
    }
}
