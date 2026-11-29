package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;
import org.keycloak.models.IdentityProviderMapperModel;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest.SetupMapper;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class SetupMappingSelectionTest {
    private static SetupPolicy policy(boolean editable) {
        return policy(editable, "work_email");
    }
    private static SetupPolicy policy(boolean editable, String source) {
        SetupPolicy base = SetupPolicy.generic();
        var rule = new SetupPolicy.MappingRule("email", "Work email", "email", true, editable,
                Map.of(SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, source)));
        return new SetupPolicy(1, Set.of(SetupPolicy.Protocol.oidc), Set.of("generic-oidc"),
                base.allowedOidcAuthMethods(), 600, 3600, true, true, List.of(rule), base.branding(),
                base.completion(), Set.of(), base.domains());
    }
    private static SetupMapper mapper(String target, String source) {
        SetupMapper mapper = new SetupMapper(); mapper.setUserAttribute(target); mapper.setAttributeName(source);
        return mapper;
    }
    @Test public void fixedRequiredSourceCannotBeOmittedOrChanged() {
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(policy(false), SetupPolicy.Protocol.oidc, List.of(), Set.of(), true));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(policy(false), SetupPolicy.Protocol.oidc,
                        List.of(mapper("email", "alternate")), Set.of(), true));
        assertEquals("work_email", SetupMappingSelection.validate(policy(false), SetupPolicy.Protocol.oidc,
                List.of(mapper("email", "work_email")), Set.of(), true).get(0).source().name());
    }
    @Test public void explicitProfileCannotWriteUnapprovedOrDuplicateTargets() {
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(policy(true), SetupPolicy.Protocol.oidc,
                        List.of(mapper("department", "dept")), Set.of("department"), true));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(policy(true), SetupPolicy.Protocol.oidc,
                        List.of(mapper("email", "one"), mapper("email", "two")), Set.of(), true));
    }
    @Test public void editableSourceMustRemainSimpleAndTargetMustStillExist() {
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(policy(true), SetupPolicy.Protocol.oidc,
                        List.of(mapper("email", "${inject}")), Set.of(), true));
        assertEquals("alternate", SetupMappingSelection.validate(policy(true), SetupPolicy.Protocol.oidc,
                List.of(mapper("email", "alternate")), Set.of(), true).get(0).source().name());
    }
    @Test public void activationRejectsChangedNativeSourceAndExtraMapper() {
        IdentityProviderMapperModel fixed = new IdentityProviderMapperModel();
        fixed.setIdentityProviderMapper(org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID);
        fixed.setConfig(Map.of(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM, "alternate",
                org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, "email"));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.fromNative(policy(false), SetupPolicy.Protocol.oidc, List.of(fixed), Set.of()));
        fixed.setConfig(Map.of(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM, "work_email",
                org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, "email"));
        assertEquals(1, SetupMappingSelection.fromNative(policy(false), SetupPolicy.Protocol.oidc, List.of(fixed), Set.of()).size());
        IdentityProviderMapperModel extra = new IdentityProviderMapperModel();
        extra.setIdentityProviderMapper(fixed.getIdentityProviderMapper());
        extra.setConfig(Map.of(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM, "secret",
                org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, "role"));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.fromNative(policy(false), SetupPolicy.Protocol.oidc, List.of(fixed, extra), Set.of()));
    }
    @Test public void genericRecipientCannotMapInternalAttributes() {
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.validate(SetupPolicy.generic(), SetupPolicy.Protocol.oidc,
                        List.of(mapper("roles", "team_role")), Set.of(), false));
        assertEquals(List.of(), SetupMappingSelection.validate(SetupPolicy.generic(), SetupPolicy.Protocol.oidc,
                List.of(mapper("username", "preferred_username")), Set.of(), false));
    }
    @Test public void olderUriDraftIsEditableAndRequiresTheCorrectNativePathToPassActivation() {
        String uri = "https://claims.example/user/email";
        var policy = policy(false, uri);
        var nativeMapper = new IdentityProviderMapperModel();
        nativeMapper.setIdentityProviderMapper(org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID);
        nativeMapper.setConfig(Map.of("claim", uri, "user.attribute", "email"));
        var stored = List.of(nativeMapper);
        assertEquals(uri, SetupMappingSelection.readDraftMappers(policy, SetupPolicy.Protocol.oidc, stored, Set.of(), true)
                .get(0).getAttributeName());
        assertThrows(IllegalArgumentException.class, () -> SetupMappingSelection.fromNative(policy, SetupPolicy.Protocol.oidc, stored, Set.of()));
        nativeMapper.setConfig(Map.of("claim", "https://claims\\.example/user/email", "user.attribute", "email"));
        assertEquals(uri, SetupMappingSelection.fromNative(policy, SetupPolicy.Protocol.oidc, stored, Set.of()).get(0).source().name());
    }
    @Test public void genericMappingsRejectRepeatedDestinationsForEitherProtocol() {
        for (var protocol : SetupPolicy.Protocol.values()) {
            assertThrows(IllegalArgumentException.class,
                    () -> SetupMappingSelection.validate(SetupPolicy.generic(), protocol,
                            List.of(mapper("email", "mail"), mapper("email", "other_mail")), Set.of(), false));
        }
    }
    @Test public void genericMappingsRejectOversizedLists() {
        List<SetupMapper> mappings = java.util.stream.IntStream.range(0, 33)
                .mapToObj(i -> mapper("email", "mail" + i)).toList();
        for (var protocol : SetupPolicy.Protocol.values()) {
            assertThrows(IllegalArgumentException.class,
                    () -> SetupMappingSelection.validate(SetupPolicy.generic(), protocol, mappings, Set.of(), false));
        }
    }
    @Test public void genericMappingsKeepAllFourDistinctBuiltinDestinations() {
        for (var protocol : SetupPolicy.Protocol.values()) {
            assertEquals(List.of(), SetupMappingSelection.validate(SetupPolicy.generic(), protocol,
                    List.of(mapper("email", "mail"), mapper("firstName", "given_name"),
                            mapper("lastName", "family_name"), mapper("username", "account_id")), Set.of(), false));
            assertEquals(List.of(), SetupMappingSelection.validate(SetupPolicy.generic(), protocol, null, Set.of(), false));
        }
    }
    @Test public void genericNativeReadbackAndActivationRejectRepeatedDestinations() {
        for (var protocol : SetupPolicy.Protocol.values()) {
            List<IdentityProviderMapperModel> mappers = java.util.stream.IntStream.range(0, 2).mapToObj(i -> {
                var nativeMapper = new IdentityProviderMapperModel();
                nativeMapper.setIdentityProviderMapper(protocol == SetupPolicy.Protocol.oidc
                        ? org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID
                        : org.keycloak.broker.saml.mappers.UserAttributeMapper.PROVIDER_ID);
                nativeMapper.setConfig(Map.of("user.attribute", "email",
                        protocol == SetupPolicy.Protocol.oidc ? "claim" : "attribute.name", "mail" + i));
                return nativeMapper;
            }).toList();
            assertThrows(IllegalArgumentException.class,
                    () -> SetupMappingSelection.fromNative(SetupPolicy.generic(), protocol, mappers, Set.of(), false));
            assertThrows(IllegalArgumentException.class,
                    () -> SetupMappingSelection.readDraftMappers(SetupPolicy.generic(), protocol, mappers, Set.of(), false));
        }
    }
    @Test public void explicitProfilesKeepTheirThirtyTwoApprovedCustomTargets() {
        SetupPolicy base = SetupPolicy.generic();
        List<SetupPolicy.MappingRule> rules = java.util.stream.IntStream.range(0, 32).mapToObj(i ->
                new SetupPolicy.MappingRule("rule" + i, "Field " + i, "custom" + i, false, true, Map.of(
                        SetupPolicy.Protocol.oidc, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "claim" + i),
                        SetupPolicy.Protocol.saml, new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "claim" + i))))
                .toList();
        SetupPolicy profile = new SetupPolicy(base.schemaVersion(), base.allowedProtocols(), base.allowedProviderIds(),
                base.allowedOidcAuthMethods(), base.defaultTtlSeconds(), base.maxTtlSeconds(),
                base.requireTwoSuccessfulTests(), base.allowDraftCorrections(), rules, base.branding(),
                base.completion(), base.maintenanceCapabilities(), base.domains());
        Set<String> targets = rules.stream().map(SetupPolicy.MappingRule::target).collect(java.util.stream.Collectors.toSet());
        List<SetupMapper> mappings = java.util.stream.IntStream.range(0, 32)
                .mapToObj(i -> mapper("custom" + i, "claim" + i)).toList();
        for (var protocol : SetupPolicy.Protocol.values()) {
            assertEquals(32, SetupMappingSelection.validate(profile, protocol, mappings, targets, true).size());
        }
    }
    @Test public void genericSamlCannotHideDuplicateUsernameBehindDifferentNativeMapperTypes() {
        var template = new IdentityProviderMapperModel();
        template.setIdentityProviderMapper(org.keycloak.broker.saml.mappers.UsernameTemplateMapper.PROVIDER_ID);
        template.setConfig(Map.of("template", "${ATTRIBUTE.employeeId}", "target", "LOCAL"));
        var attribute = new IdentityProviderMapperModel();
        attribute.setIdentityProviderMapper(org.keycloak.broker.saml.mappers.UserAttributeMapper.PROVIDER_ID);
        attribute.setConfig(Map.of("user.attribute", "username", "attribute.friendly.name", "account_id"));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.fromNative(SetupPolicy.generic(), SetupPolicy.Protocol.saml,
                        List.of(template, attribute), Set.of(), false));
    }
    @Test public void genericNativeMapperRecheckAllowsOnlyBuiltins() {
        IdentityProviderMapperModel mapper = new IdentityProviderMapperModel();
        mapper.setIdentityProviderMapper(org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID);
        mapper.setConfig(Map.of(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM, "preferred_username",
                org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, "username"));
        assertEquals(List.of(), SetupMappingSelection.fromNative(SetupPolicy.generic(), SetupPolicy.Protocol.oidc,
                List.of(mapper), Set.of(), false));
        mapper.setConfig(Map.of(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM, "role",
                org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, "roles"));
        assertThrows(IllegalArgumentException.class,
                () -> SetupMappingSelection.fromNative(SetupPolicy.generic(), SetupPolicy.Protocol.oidc,
                        List.of(mapper), Set.of(), false));
    }

    @Test public void readbackReconstructsTheExactSamlUsernameSourceWithoutLeakingTemplateSyntax() {
        IdentityProviderMapperModel nativeMapper = new IdentityProviderMapperModel();
        nativeMapper.setName("employee username");
        nativeMapper.setIdentityProviderMapper(org.keycloak.broker.saml.mappers.UsernameTemplateMapper.PROVIDER_ID);
        nativeMapper.setConfig(Map.of(org.keycloak.broker.saml.mappers.UsernameTemplateMapper.TEMPLATE,
                "${ATTRIBUTE.employeeId}", org.keycloak.broker.saml.mappers.UsernameTemplateMapper.TARGET, "LOCAL"));
        var readback = SetupMappingSelection.readDraftMappers(SetupPolicy.generic(), SetupPolicy.Protocol.saml,
                List.of(nativeMapper), Set.of(), false);
        assertEquals(1, readback.size());
        assertEquals("employee username", readback.get(0).getName());
        assertEquals("username", readback.get(0).getUserAttribute());
        assertEquals("employeeId", readback.get(0).getAttributeName());
        assertEquals(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, readback.get(0).getSourceKind());
    }
}
