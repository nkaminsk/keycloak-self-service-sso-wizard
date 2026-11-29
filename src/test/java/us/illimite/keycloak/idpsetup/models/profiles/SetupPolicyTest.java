package us.illimite.keycloak.idpsetup.models.profiles;

import static org.junit.Assert.*;
import java.util.Set;
import org.junit.Test;

public class SetupPolicyTest {
    @Test public void optionalHeaderColorPreservesLegacySnapshotsAndSeparatesBrandColors() throws Exception {
        String legacy = SetupPolicy.generic().canonicalJson();
        assertFalse(legacy.contains("headerColor"));
        assertEquals(legacy, SetupPolicy.parse(legacy).canonicalJson());
        String branded = legacy.replace("\"branding\":{", "\"branding\":{\"headerColor\":\"#fffefa\",");
        var policy = SetupPolicy.parse(branded);
        var branding = new com.fasterxml.jackson.databind.ObjectMapper().readTree(policy.canonicalJson()).get("branding");
        assertEquals("#fffefa", branding.get("headerColor").asText());
        assertEquals("#006D77", branding.get("accent").asText());
        assertEquals(policy, SetupPolicy.parse(org.keycloak.util.JsonSerialization.mapper.writeValueAsString(policy)));
        assertNotEquals(SetupPolicy.generic().hash(), policy.hash());
        assertEquals(legacy, SetupPolicy.parse(branded.replace("\"#fffefa\"", "null")).canonicalJson());
        for (String invalid : new String[] { "", "#fff", "red", "#12345678", "#000000;background:red" }) {
            assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(branded.replace("#fffefa", invalid)));
        }
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(branded.replace("\"#fffefa\"", "123456")));
    }
    @Test public void optionalWelcomeTextRoundTripsWithoutChangingLegacyBranding() throws Exception {
        String legacy = SetupPolicy.generic().canonicalJson();
        assertFalse(legacy.contains("welcome"));
        assertEquals("{\"accent\":\"#006D77\",\"logoAssetId\":null,\"name\":\"Identity provider setup\"}",
                new com.fasterxml.jackson.databind.ObjectMapper().readTree(legacy).get("branding").toString());
        assertEquals(legacy, SetupPolicy.parse(legacy).canonicalJson());
        String branded = legacy.replace("\"branding\":{", "\"branding\":{\"welcomeHeading\":\"Connect to Example app\",\"welcomeText\":\"Configure your organization’s single sign-on.\",");
        var policy = SetupPolicy.parse(branded);
        assertTrue(policy.canonicalJson().contains("Connect to Example app"));
        assertEquals(policy, SetupPolicy.parse(policy.canonicalJson()));
        assertEquals(policy, SetupPolicy.parse(org.keycloak.util.JsonSerialization.mapper.writeValueAsString(policy)));
        assertTrue(SetupPolicy.parse(branded.replace("Configure your organization’s single sign-on.", "First line\\nSecond line"))
                .canonicalJson().contains("First line\\nSecond line"));
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(branded.replace("Connect to Example app", "x".repeat(81))));
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(branded.replace("Connect to Example app", "<b>Welcome</b>")));
        for (String invalid : new String[] { "<b>Welcome</b>", "x".repeat(501), "bad\\u0000text" }) {
            assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(
                    branded.replace("Configure your organization’s single sign-on.", invalid)));
        }
    }
    @Test public void nativeNonNullMapperPolicyRoundTripKeepsNullableCreatorProperties() throws Exception {
        var mapper=org.keycloak.util.JsonSerialization.mapper;
        String json=mapper.writeValueAsString(SetupPolicy.generic());
        assertEquals(SetupPolicy.generic(),SetupPolicy.parse(json));
    }
    @Test public void strictInputAndCanonicalSnapshot() {
        SetupPolicy policy = SetupPolicy.generic();
        assertEquals(policy, SetupPolicy.parse(policy.canonicalJson()));
        assertEquals(64, policy.hash().length());
        assertEquals(policy.hash(), SetupPolicy.parse(" \n" + policy.canonicalJson()).hash());
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(policy.canonicalJson().replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"admin\":true")));
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(policy.canonicalJson().replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")));
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(policy.canonicalJson().replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\"")));
        assertThrows(IllegalArgumentException.class, () -> SetupPolicy.parse(policy.canonicalJson() + " {}"));
        assertThrows(UnsupportedOperationException.class, () -> policy.allowedProtocols().clear());
        assertFalse(policy.requireTwoSuccessfulTests());
    }

    @Test public void nativeCustomAttributesNeedExplicitProfileApprovalAndReservedAlwaysDenied() {
        MappingTargetPolicy.validate("email", Set.of(), false);
        assertThrows(IllegalArgumentException.class, () -> MappingTargetPolicy.validate("department", Set.of("department"), false));
        MappingTargetPolicy.validate("department", Set.of("department"), true);
        assertThrows(IllegalArgumentException.class, () -> MappingTargetPolicy.validate("removed", Set.of(), true));
        for (String target : Set.of("roles", "realmRoles", "groups", "organization", "credentials", "password", "federatedIdentity", "broker.id", "LDAP_ID", "KC_IDP_HINT", "illimite.unified.identity", "unifiedStaffId", "${email}", "attributes.roles")) {
            assertThrows(target, IllegalArgumentException.class, () -> MappingTargetPolicy.validate(target, Set.of(target), true));
        }
    }

    @Test public void issuerCanOnlyNarrowFrozenPolicy() {
        SetupPolicy generic = SetupPolicy.generic();
        assertTrue(generic.narrow(Set.of(SetupPolicy.Protocol.oidc), 120, true).requireTwoSuccessfulTests());
        assertThrows(IllegalArgumentException.class, () -> generic.narrow(Set.of(), 120, false));
        assertThrows(IllegalArgumentException.class, () -> generic.narrow(Set.of(SetupPolicy.Protocol.oidc), generic.maxTtlSeconds() + 1, false));
        SetupPolicy strict = generic.narrow(Set.of(SetupPolicy.Protocol.oidc), 120, true);
        assertThrows(IllegalArgumentException.class, () -> strict.narrow(Set.of(SetupPolicy.Protocol.saml), 60, true));
        assertThrows(IllegalArgumentException.class, () -> strict.narrow(Set.of(SetupPolicy.Protocol.oidc), 60, false));
    }

    @Test public void requiredMappingMustHaveCompatibleSourceForEveryAllowedProtocol() {
        SetupPolicy base = SetupPolicy.generic();
        SetupPolicy.MappingRule missingSaml = new SetupPolicy.MappingRule("staffId", "Staff ID", "email", true, false,
                java.util.Map.of(SetupPolicy.Protocol.oidc,
                        new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "staff_id")));
        assertThrows(IllegalArgumentException.class, () -> new SetupPolicy(1, base.allowedProtocols(),
                base.allowedProviderIds(), base.allowedOidcAuthMethods(), base.defaultTtlSeconds(),
                base.maxTtlSeconds(), false, true, java.util.List.of(missingSaml), base.branding(),
                base.completion(), base.maintenanceCapabilities(), base.domains()));
    }
    @Test public void shortPositiveIssuerLifetimeRemainsValidForGenericLinks() {
        SetupPolicy generic = SetupPolicy.generic();
        assertEquals(5, generic.narrow(Set.of(SetupPolicy.Protocol.oidc), 5, false).defaultTtlSeconds());
        assertThrows(IllegalArgumentException.class, () -> generic.narrow(Set.of(SetupPolicy.Protocol.oidc), 0, false));
    }
    @Test public void nativeOidcAuthenticationMethodMustBeOwnerApproved() {
        SetupPolicy.generic().requireOidcAuthMethod("client_secret_post");
        assertThrows(IllegalArgumentException.class,
                () -> SetupPolicy.generic().requireOidcAuthMethod("private_key_jwt"));
        assertThrows(IllegalArgumentException.class,
                () -> SetupPolicy.generic().requireOidcAuthMethod("unknown"));
    }
    @Test public void samlUsernameRequiresANativeNameSource() {
        SetupPolicy base = SetupPolicy.generic();
        var rule = new SetupPolicy.MappingRule("username", "Username", "username", true, false,
                java.util.Map.of(SetupPolicy.Protocol.saml,
                        new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME, "uid")));
        assertThrows(IllegalArgumentException.class, () -> new SetupPolicy(1, Set.of(SetupPolicy.Protocol.saml),
                Set.of("generic-saml"), Set.of(), 600, 3600, false, true, java.util.List.of(rule),
                base.branding(), base.completion(), Set.of(), base.domains()));
    }
}
