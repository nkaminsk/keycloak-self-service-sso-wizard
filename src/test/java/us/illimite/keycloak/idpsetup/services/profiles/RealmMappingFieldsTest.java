package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest.SetupMapper;
import us.illimite.keycloak.idpsetup.models.profiles.EffectiveSetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class RealmMappingFieldsTest {
    @Test public void enrichedPoliciesMustFitTheRecipientParserBeforeIssuance() {
        var base = SetupPolicy.generic();
        var fields = new TreeSet<String>();
        for (int i = 0; i < 32; i++) fields.add("custom" + i + "X".repeat(120));
        var targets = new ArrayList<>(List.of("email", "username", "firstName", "lastName"));
        targets.addAll(fields.stream().limit(28).toList());
        var rules = new ArrayList<SetupPolicy.MappingRule>();
        for (int i = 0; i < 32; i++) rules.add(new SetupPolicy.MappingRule("rule" + i + "X".repeat(57), "一".repeat(80), targets.get(i), false, true,
                Map.of(SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "一".repeat(224)),
                        SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "一".repeat(224)))));
        var template = new SetupPolicy(1, base.allowedProtocols(), base.allowedProviderIds(), base.allowedOidcAuthMethods(),
                base.defaultTtlSeconds(), base.maxTtlSeconds(), false, true, rules, base.branding(), base.completion(), Set.of(), base.domains());
        assertEquals(template, SetupPolicy.parse(template.canonicalJson()));
        var enriched = RealmMappingFields.apply(template, fields, fields);
        assertTrue(enriched.canonicalJson().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > SetupPolicy.MAX_JSON_BYTES);
        assertThrows(IllegalArgumentException.class, () -> EffectiveSetupPolicy.of("profile", 1, enriched, 3600));
    }
    @Test public void longNativeNamesRemainUsableAsApprovedFields() {
        String field = "employee" + "X".repeat(120);
        assertEquals(Set.of(field), RealmMappingFields.validate(Set.of(field), Set.of(field)));
        var policy = RealmMappingFields.apply(SetupPolicy.generic(), Set.of(field), Set.of(field));
        assertEquals(field, policy.additionalMappings().get(0).target());
        assertTrue(policy.additionalMappings().get(0).label().length() <= 80);
        assertEquals(policy, SetupPolicy.parse(policy.canonicalJson()));
    }
    @Test public void onlyApprovedExistingSafeCustomFieldsAreOffered() {
        assertEquals(Set.of("employeeId"), RealmMappingFields.available(Set.of("email", "Email", "roles", "password", "employeeId")));
        assertThrows(IllegalArgumentException.class, () -> RealmMappingFields.validate(Set.of("missing"), Set.of("employeeId")));
        assertThrows(IllegalArgumentException.class, () -> RealmMappingFields.validate(Set.of("roles"), Set.of("roles")));
        assertThrows(IllegalArgumentException.class, () -> RealmMappingFields.validate(Set.of("email"), Set.of("email")));
        assertThrows(IllegalArgumentException.class, () -> RealmMappingFields.validate(Collections.singleton(null), Set.of("employeeId")));
        assertThrows(IllegalArgumentException.class, () -> RealmMappingFields.validate(
                java.util.stream.IntStream.range(0, 33).mapToObj(i -> "custom" + i).collect(java.util.stream.Collectors.toSet()), Set.of()));
    }

    @Test public void realmExtrasAreFrozenSeparatelyFromProfileDefaults() {
        var policy = RealmMappingFields.apply(SetupPolicy.generic(), Set.of("employeeId"), Set.of("employeeId", "department"));
        assertEquals(2, policy.schemaVersion());
        assertEquals(SetupPolicy.generic().mappings(), policy.mappings());
        assertEquals(List.of("employeeId"), policy.additionalMappings().stream().map(SetupPolicy.MappingRule::target).toList());
        var extra = policy.additionalMappings().get(0);
        assertFalse(extra.required()); assertTrue(extra.sourceEditable());
        assertEquals("employeeId", extra.defaultSourceByProtocol().get(SetupPolicy.Protocol.oidc).name());
        assertEquals(policy, SetupPolicy.parse(policy.canonicalJson()));
        assertEquals(policy.hash(), SetupPolicy.parse(policy.canonicalJson()).hash());
        var selected = SetupMappingSelection.validate(policy, SetupPolicy.Protocol.oidc,
                List.of(mapper("employeeId", "employeeNumber")), Set.of("employeeId"), false);
        assertEquals("employeeNumber", selected.get(0).source().name());
        assertThrows(IllegalArgumentException.class, () -> SetupMappingSelection.validate(policy, SetupPolicy.Protocol.oidc,
                List.of(mapper("department", "department")), Set.of("employeeId", "department"), false));
        assertEquals(Set.of("employeeId"), policy.additionalMappings().stream().map(SetupPolicy.MappingRule::target).collect(java.util.stream.Collectors.toSet()));
    }

    @Test public void v1AuthorityAndGenericBuiltinsRemainCompatible() {
        var legacy = SetupPolicy.generic();
        String json = legacy.canonicalJson();
        assertFalse(json.contains("additionalMappings"));
        assertEquals(json, SetupPolicy.parse(json).canonicalJson());
        assertEquals(legacy.hash(), SetupPolicy.parse(json).hash());
        assertEquals(legacy, RealmMappingFields.apply(legacy, Set.of(), Set.of()));
        var extended = RealmMappingFields.apply(legacy, Set.of("employeeId"), Set.of("employeeId"));
        SetupMappingSelection.validate(extended, SetupPolicy.Protocol.oidc, List.of(mapper("username", "preferred_username")), Set.of("employeeId"), false);
    }

    @Test public void optionalUnavailableDefaultsAreOmittedAndRequiredOnesExplainTheFailure() {
        for (boolean required : List.of(false, true)) {
            var profile = profile(required, false);
            if (required) {
                var missing = assertThrows(RealmMappingFields.RequiredFieldUnavailable.class,
                        () -> RealmMappingFields.apply(profile, Set.of(), Set.of("employeeId")));
                assertTrue(missing.getMessage().contains("employeeId"));
                assertThrows(RealmMappingFields.RequiredFieldUnavailable.class,
                        () -> RealmMappingFields.apply(profile, Set.of("employeeId"), Set.of()));
            } else assertTrue(RealmMappingFields.apply(profile, Set.of(), Set.of("employeeId")).mappings().isEmpty());
        }
    }

    @Test public void extrasCannotBypassLockedOrRequiredProfileRules() {
        var policy = RealmMappingFields.apply(profile(true, false), Set.of("employeeId"), Set.of("employeeId"));
        assertTrue(policy.additionalMappings().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> SetupMappingSelection.validate(policy, SetupPolicy.Protocol.oidc, List.of(), Set.of("employeeId"), true));
        assertThrows(IllegalArgumentException.class, () -> SetupMappingSelection.validate(policy, SetupPolicy.Protocol.oidc,
                List.of(mapper("employeeId", "other")), Set.of("employeeId"), true));
    }

    private static SetupPolicy profile(boolean required, boolean editable) {
        var b = SetupPolicy.generic();
        return new SetupPolicy(1, b.allowedProtocols(), b.allowedProviderIds(), b.allowedOidcAuthMethods(), b.defaultTtlSeconds(), b.maxTtlSeconds(),
                true, true, List.of(new SetupPolicy.MappingRule("employee", "Employee ID", "employeeId", required, editable, Map.of(
                    SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "employeeNumber"),
                    SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "employeeNumber")))),
                b.branding(), b.completion(), Set.of(), b.domains());
    }
    private static SetupMapper mapper(String target, String source) {
        var mapper = new SetupMapper(); mapper.setUserAttribute(target); mapper.setAttributeName(source); return mapper;
    }
}
