package us.illimite.keycloak.idpsetup.services.registration;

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

    @Test public void probeClientIsHardenedToRequirePkceAndTheRedirectOnlyBrowserFlow() {
        var attributes = new HashMap<String, String>();
        var overrides = new HashMap<String, String>();
        int[] writes = new int[1];
        var client = (ClientModel) Proxy.newProxyInstance(ClientModel.class.getClassLoader(), new Class<?>[]{ClientModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAttribute" -> attributes.get((String) args[0]);
                    case "setAttribute" -> { writes[0]++; attributes.put((String) args[0], (String) args[1]); yield null; }
                    case "getAuthenticationFlowBindingOverride" -> overrides.get((String) args[0]);
                    case "setAuthenticationFlowBindingOverride" -> { writes[0]++; overrides.put((String) args[0], (String) args[1]); yield null; }
                    default -> throw new AssertionError(method.getName());
                });
        // A legacy probe client from an earlier release is upgraded in place.
        attributes.put("pkce.code.challenge.method", "plain");
        overrides.put("browser", "someone-elses-flow");

        SetupTestClient.harden(client, "probe-browser-flow");
        assertEquals("S256", attributes.get("pkce.code.challenge.method"));
        assertEquals("probe-browser-flow", overrides.get("browser"));
        int afterUpgrade = writes[0];
        SetupTestClient.harden(client, "probe-browser-flow");
        assertEquals("an already hardened client is not rewritten", afterUpgrade, writes[0]);
    }

    @Test public void throwawayPkceChallengesAreUnpredictableS256Values() {
        String first = SetupTestClient.throwawayCodeChallenge();
        String second = SetupTestClient.throwawayCodeChallenge();
        assertTrue(first, first.matches("[A-Za-z0-9_-]{43}"));
        assertNotEquals(first, second);
    }
}
