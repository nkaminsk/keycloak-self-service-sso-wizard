package us.illimite.keycloak.idpsetup.client;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ProtocolMapperModel;
import static org.junit.Assert.*;

public class SetupTestClientTest {
    private static final String CALLBACK="https://identity.example.test/realms/customer/idp-setup";
    private static Map<String,Object> profile() {
        var values=new HashMap<String,Object>();
        values.put("getClientId",SetupTestClient.CLIENT_ID);values.put("getAttribute","v2");
        values.put("getProtocol","openid-connect");values.put("isEnabled",true);
        values.put("isPublicClient",true);values.put("isStandardFlowEnabled",true);
        values.put("getRedirectUris",Set.of(CALLBACK));values.put("getWebOrigins",Set.of());
        return values;
    }
    private static ClientModel client(Map<String,Object> values) {
        return (ClientModel)Proxy.newProxyInstance(ClientModel.class.getClassLoader(),new Class<?>[]{ClientModel.class},(proxy,method,args)->{
            if(method.getName().equals("getProtocolMappersStream"))
                return values.containsKey("mapper")?Stream.of(new ProtocolMapperModel()):Stream.empty();
            if(values.containsKey(method.getName()))return values.get(method.getName());
            if(method.getReturnType()==boolean.class)return false;
            return null;
        });
    }
    @Test public void requiresExactMarkedPublicProbeProfile() {
        assertTrue(SetupTestClient.valid(client(profile()),CALLBACK));
        for(String flag:Set.of("isEnabled","isPublicClient","isStandardFlowEnabled")) {
            var values=profile();values.put(flag,false);assertFalse(SetupTestClient.valid(client(values),CALLBACK));
        }
        for(String flag:Set.of("isImplicitFlowEnabled","isDirectAccessGrantsEnabled","isServiceAccountsEnabled","isFullScopeAllowed")) {
            var values=profile();values.put(flag,true);assertFalse(SetupTestClient.valid(client(values),CALLBACK));
        }
    }
    @Test public void rejectsForeignIdentityRedirectsAndTokenMappers() {
        for(String field:Set.of("getClientId","getAttribute","getProtocol")) {
            var values=profile();values.put(field,"foreign");assertFalse(SetupTestClient.valid(client(values),CALLBACK));
        }
        var wildcard=profile();wildcard.put("getRedirectUris",Set.of(CALLBACK+"/*"));assertFalse(SetupTestClient.valid(client(wildcard),CALLBACK));
        var origin=profile();origin.put("getWebOrigins",Set.of("*"));assertFalse(SetupTestClient.valid(client(origin),CALLBACK));
        var mapper=profile();mapper.put("mapper",true);assertFalse(SetupTestClient.valid(client(mapper),CALLBACK));
    }
}
