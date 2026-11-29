package us.illimite.keycloak.idpsetup.services.probes;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import org.junit.Test;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import java.util.Map;
import java.util.stream.Stream;

public class ProbeConfigurationFingerprintTest {
    @Test public void credentialAndMapperChangesInvalidateTestedConfiguration() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("oidc");
        provider.setAlias("draft");
        provider.setInternalId("provider");
        provider.getConfig().put("clientSecret", "secret-one");
        IdentityProviderMapperModel mapper = mapper("one");
        String original = ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper));
        provider.getConfig().put("clientSecret", "secret-two");
        assertNotEquals(original, ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper)));
        provider.getConfig().put("clientSecret", "secret-one");
        assertNotEquals(original, ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper("two"))));
        assertEquals(original, ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper)));
    }

    @Test public void mapperOrderDoesNotChangeFingerprint() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("saml");
        provider.setAlias("draft");
        provider.setInternalId("provider");
        assertEquals(ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper("one"), mapper("two"))),
                ProbeConfigurationFingerprint.compute(provider, Stream.of(mapper("two"), mapper("one"))));
    }

    private static IdentityProviderMapperModel mapper(String value) {
        var mapper = new IdentityProviderMapperModel();
        mapper.setName("test");
        mapper.setIdentityProviderMapper("oidc-user-attribute-idp-mapper");
        mapper.setConfig(Map.of("claim", value));
        return mapper;
    }
}
