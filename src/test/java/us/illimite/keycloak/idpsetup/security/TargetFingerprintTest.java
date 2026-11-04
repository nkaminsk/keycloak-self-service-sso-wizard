package us.illimite.keycloak.idpsetup.security;
import static org.junit.Assert.*;
import java.util.*;
import java.util.stream.Stream;
import org.junit.Test;
import org.keycloak.models.*;
public class TargetFingerprintTest {
    @Test public void credentialsMappersAndRoutingAllInvalidateSnapshot() {
        var p = new IdentityProviderModel(); p.setInternalId("id"); p.setAlias("live"); p.setProviderId("oidc");
        p.setConfig(new HashMap<>(Map.of("clientSecret","old")));
        String original = TargetFingerprint.compute(p,Stream.empty(),List.of("domain:example.org:true"));
        p.getConfig().put("clientSecret","new");
        assertNotEquals(original,TargetFingerprint.compute(p,Stream.empty(),List.of("domain:example.org:true")));
        p.getConfig().put("clientSecret","old");
        var mapper = new IdentityProviderMapperModel(); mapper.setName("name"); mapper.setIdentityProviderMapper("oidc-user-attribute-idp-mapper"); mapper.setConfig(Map.of("claim","name"));
        assertNotEquals(original,TargetFingerprint.compute(p,Stream.of(mapper),List.of("domain:example.org:true")));
        assertNotEquals(original,TargetFingerprint.compute(p,Stream.empty(),List.of("domain:example.org:false")));
    }
}
