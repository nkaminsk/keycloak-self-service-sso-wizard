package us.illimite.keycloak.idpsetup.providers.authentication;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.net.URI;
import javax.xml.datatype.DatatypeFactory;

import org.junit.Test;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.saml.SAMLEndpoint;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.dom.saml.v2.assertion.SubjectType;
import org.keycloak.dom.saml.v2.assertion.AttributeType;
import org.keycloak.dom.saml.v2.assertion.AttributeStatementType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import java.util.HashMap;
import java.util.Map;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.representations.IDToken;
import org.keycloak.sessions.AuthenticationSessionModel;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult.Verdict;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.probes.ProbePayload;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.repositories.probes.ProbeStore;
import us.illimite.keycloak.idpsetup.services.probes.ProbeActivationPolicy;
import us.illimite.keycloak.idpsetup.services.probes.ProbeAttemptService;
import us.illimite.keycloak.idpsetup.services.profiles.SetupMappingSelection;

public class SetupProbeAuthenticatorTest {
    private static final String TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    private static final String PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    @Test public void optionalFirstSuccessStillAcceptsCurrentSecondCallbackAndDetectsChangedSubject() {
        var memory = new HashMap<String, Map<String, String>>();
        var nativeSession = memorySession(memory);
        var attempts = new ProbeAttemptService(nativeSession);
        var scope = new ProbeScope("realm", "link", 1, "generation", "provider", "a".repeat(64));
        var link = new IdentityProviderSetupLink();
        link.setStatus(IdentityProviderSetupStatus.TEST_STARTED);
        String firstState = attempts.issue(scope, 1);
        String secondState = attempts.issue(scope, 2);
        var first = SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, firstState);
        var probes = new ProbeStore(nativeSession);
        var firstResult = probes.recordScoped(scope, first.orElseThrow().run(), "oidc", null,
                new ProbePayload("subject-one", null, null, true, false), false);
        assertTrue(ProbeActivationPolicy.isSuccessful(firstResult, false));
        assertFalse(ProbeActivationPolicy.isSuccessful(firstResult, true));
        assertTrue(SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, firstState).isEmpty());
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        link.setStatus(IdentityProviderSetupStatus.TEST_SUCCEEDED);
        var second = SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, secondState);
        var changed = probes.recordScoped(scope, second.orElseThrow().run(), "oidc", null,
                new ProbePayload("subject-two", null, null, true, false), false);
        assertEquals("transient_confirmed", changed.getMessageCode());
        assertFalse(ProbeActivationPolicy.isSuccessful(changed, false));
        assertTrue(SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, secondState).isEmpty());
        assertEquals(Verdict.TRANSIENT_CONFIRMED, probes.read(scope).getVerdict());
    }
    @Test public void currentSecondCallbackAcceptsSameSubjectButRejectsStaleAndTerminalAttempts() {
        var nativeSession = memorySession(new HashMap<>());
        var attempts = new ProbeAttemptService(nativeSession);
        var scope = new ProbeScope("realm", "link", 1, "generation", "provider", "a".repeat(64));
        var stale = new ProbeScope("realm", "link", 1, "old-generation", "provider", "a".repeat(64));
        var link = new IdentityProviderSetupLink();
        link.setStatus(IdentityProviderSetupStatus.TEST_STARTED);
        var first = SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, attempts.issue(scope, 1));
        var probes = new ProbeStore(nativeSession);
        probes.recordScoped(scope, first.orElseThrow().run(), "oidc", null,
                new ProbePayload("same", null, null, true, false), false);
        link.setStatus(IdentityProviderSetupStatus.TEST_SUCCEEDED);
        String old = attempts.issue(stale, 2);
        assertTrue(SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, old).isEmpty());
        assertTrue(SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope,
                attempts.issue(scope, 1)).isEmpty());
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        String current = attempts.issue(scope, 2);
        var second = SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope, current);
        var result = probes.recordScoped(scope, second.orElseThrow().run(), "oidc", null,
                new ProbePayload("same", null, null, true, false), false);
        assertTrue(ProbeActivationPolicy.isSuccessful(result, false));
        for (var terminal : new IdentityProviderSetupStatus[] {
                IdentityProviderSetupStatus.ACTIVATING, IdentityProviderSetupStatus.ACTIVATED,
                IdentityProviderSetupStatus.REVOKED }) {
            link.setStatus(terminal);
            assertTrue(SetupProbeAuthenticator.consumeCurrentAttempt(attempts, link, scope,
                    attempts.issue(scope, 2)).isEmpty());
        }
        assertTrue(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
    }
    @Test
    public void requiredOidcClaimReadsVerifiedTokenAndReturnsOnlySafeVerdict() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("oidc");
        provider.setEnabled(true);
        BrokeredIdentityContext broker = new BrokeredIdentityContext("subject", provider);
        var token = new org.keycloak.representations.JsonWebToken();
        token.setOtherClaims("email", "person-secret@example.invalid");
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        var selection = java.util.List.of(new SetupMappingSelection.Selection("mail", "Work email", "email", true,
                new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "email")));
        var result = SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker);
        assertTrue(result.passed());
        assertFalse(result.toString().contains("person-secret@example.invalid"));
    }
    @Test public void requiredIssuerMappingMatchesTheNativeAttributeImporter() {
        var broker = oidcBroker();
        var token = new org.keycloak.representations.JsonWebToken();
        token.issuer("https://issuer.example");
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        var selection = java.util.List.of(new SetupMappingSelection.Selection("issuer", "Issuer", "sourceIssuer", true,
                new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, "iss")));
        var mapping = new org.keycloak.models.IdentityProviderMapperModel();
        mapping.setConfig(Map.of("claim", "iss", "user.attribute", "sourceIssuer"));
        var mapper = new org.keycloak.broker.oidc.mappers.UserAttributeMapper();
        mapper.preprocessFederatedIdentity(null, null, mapping, broker);
        assertNull(broker.getUserAttribute("sourceIssuer"));
        assertFalse(SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker).passed());
        broker.getContextData().put(OIDCIdentityProvider.USER_INFO,
                org.keycloak.util.JsonSerialization.mapper.createObjectNode().put("iss", token.getIssuer()));
        mapper.preprocessFederatedIdentity(null, null, mapping, broker);
        assertEquals(token.getIssuer(), broker.getUserAttribute("sourceIssuer"));
        assertTrue(SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker).passed());
    }

    @Test public void requiredOidcProbeMatchesNativeUriAndNestedSources() {
        String uri = "https://claims.example/user/email";
        var broker = oidcBroker();
        var token = new IDToken();
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        for (String name : java.util.List.of(uri, "profile.email")) {
            var selection = java.util.List.of(new SetupMappingSelection.Selection("email", "Email", "email", true,
                    new SetupPolicy.MappingSource(SetupPolicy.SourceKind.OIDC_CLAIM, name)));
            token.getOtherClaims().clear();
            token.setOtherClaims("https://claims", Map.of("example/user/email", "unrelated"));
            token.setOtherClaims("profile.email", "unrelated");
            assertFalse(name, SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker).passed());
            token.getOtherClaims().clear();
            token.setOtherClaims(uri, "work-email");
            token.setOtherClaims("profile", Map.of("email", "nested-email"));
            assertTrue(name, SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker).passed());
        }
    }
    @Test
    public void requiredSamlFriendlyNameUsesVerifiedAssertionCardinality() throws Exception {
        var selection = java.util.List.of(new SetupMappingSelection.Selection("staff", "Staff ID", "email", true,
                new SetupPolicy.MappingSource(SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME, "employeeId")));
        assertTrue(SetupProbeAuthenticator.evaluateRequiredClaims(selection,
                attributeBroker("FRIENDLY_ATTRIBUTE", "person-secret@example.invalid")).passed());
        assertFalse(SetupProbeAuthenticator.evaluateRequiredClaims(selection,
                attributeBroker("FRIENDLY_ATTRIBUTE", "one", "two")).passed());
    }
    @Test public void requiredSamlSourceRejectsCrossFieldCollisionNativeMapperConsumes() throws Exception {
        for (var kind : new SetupPolicy.SourceKind[] { SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME,
                SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME }) {
            String selector = kind == SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME
                    ? "urn:example:employee-id" : "employeeId";
            for (String target : new String[] { "email", "firstName", "staffId" }) {
                var broker = attributeBroker("SUBJECT", "first");
                var assertion = (AssertionType) broker.getContextData().get(SAMLEndpoint.SAML_ASSERTION);
                AttributeType collision = new AttributeType(kind == SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME
                        ? "urn:unrelated" : selector);
                collision.setFriendlyName(kind == SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME ? selector : "unrelated");
                collision.addAttributeValue("different");
                assertion.getAttributeStatements().iterator().next()
                        .addAttribute(new AttributeStatementType.ASTChoiceType(collision));
                var mapper = new org.keycloak.models.IdentityProviderMapperModel();
                mapper.setConfig(Map.of("user.attribute", target,
                        kind == SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME ? "attribute.name" : "attribute.friendly.name",
                        selector));
                new org.keycloak.broker.saml.mappers.UserAttributeMapper()
                        .preprocessFederatedIdentity(null, null, mapper, broker);
                if (target.equals("staffId")) {
                    assertEquals(java.util.Set.of("first", "different"),
                            java.util.Set.copyOf(broker.getAttributes().get(target)));
                } else {
                    assertTrue(java.util.Set.of("first", "different").contains(target.equals("email")
                            ? broker.getEmail() : broker.getFirstName()));
                }
                var selection = java.util.List.of(new SetupMappingSelection.Selection("staff", "Staff ID", target, true,
                        new SetupPolicy.MappingSource(kind, selector)));
                assertFalse(SetupProbeAuthenticator.evaluateRequiredClaims(selection, broker).passed());
            }
        }
    }
    @Test
    public void legacyPrincipalSettingsUseKeycloaksNameIdFallback() throws Exception {
        for (String type : new String[] { null, "", "legacy-value", "SUBJECT" }) {
            for (String format : new String[] { PERSISTENT, TRANSIENT }) {
                var broker = attributeBroker(type, "employee-123");
                returnedNameId(broker, format, "employee-123");
                ProbeStore probes = probes();
                ProbeScope scope = scope("native-fallback");
                record(probes, scope, 1, broker, "login");
                var second = record(probes, scope, 2, broker, "login");
                assertEquals(PERSISTENT.equals(format) ? Verdict.STABLE_CONFIRMED : Verdict.TRANSIENT_FORMAT,
                        second.getVerdict());
                assertEquals(PERSISTENT.equals(format), ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
            }
        }
    }

    @Test
    public void selectedStableAttributeCanPassDespiteAnUnrelatedTransientNameId() throws Exception {
        for (String type : new String[] { "ATTRIBUTE", "FRIENDLY_ATTRIBUTE" }) {
            ProbeStore probes = probes();
            ProbeScope scope = scope("stable-attribute");
            var firstBroker = attributeBroker(type, "employee-123");
            firstBroker.getIdpConfig().getConfig().put("nameIDPolicyFormat", TRANSIENT);
            var first = record(probes, scope, 1, firstBroker, "login");
            assertFalse(ProbeActivationPolicy.isSuccessful(first, true));
            assertEquals("second_login_required", first.getMessageCode());
            var secondBroker = attributeBroker(type, "employee-123");
            secondBroker.getIdpConfig().getConfig().put("nameIDPolicyFormat", TRANSIENT);
            returnedNameId(secondBroker, TRANSIENT, "another-random-nameid");
            assertTrue(ProbeActivationPolicy.isSuccessful(record(probes, scope, 2, secondBroker, "login"), true));
            assertTrue(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void changedSelectedAttributeCannotPassForEitherNativeAttributeMode() throws Exception {
        for (String type : new String[] { "ATTRIBUTE", "FRIENDLY_ATTRIBUTE" }) {
            ProbeStore probes = probes();
            ProbeScope scope = scope("changed-attribute");
            record(probes, scope, 1, attributeBroker(type, "employee-123"), "login");
            var second = record(probes, scope, 2, attributeBroker(type, "employee-456"), "login");
            assertEquals(Verdict.TRANSIENT_CONFIRMED, second.getVerdict());
            assertEquals("transient_confirmed", second.getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void missingEmptyOrAmbiguousAttributeCannotPassEitherScopedRun() throws Exception {
        for (String type : new String[] { "ATTRIBUTE", "FRIENDLY_ATTRIBUTE" }) {
            for (String[] values : new String[][] { {}, { " " }, { "employee-123", "employee-456" } }) {
                for (int invalidRun : new int[] { 1, 2 }) {
                    ProbeStore probes = probes();
                    ProbeScope scope = scope("invalid-attribute");
                    if (invalidRun == 2) record(probes, scope, 1, attributeBroker(type, "employee-123"), "login");
                    var invalid = record(probes, scope, invalidRun, attributeBroker(type, values), "login");
                    assertEquals("invalid_identifier", invalid.getMessageCode());
                    assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
                    assertNull(record(probes, scope, 2, attributeBroker(type, "employee-123"), "login"));
                }
            }
        }
    }

    @Test
    public void ownerConfiguredBrokerIdTransformationUsesTheSameIdentityAsNormalLogin() throws Exception {
        for (boolean changed : new boolean[] { false, true }) {
            ProbeStore probes = probes();
            ProbeScope scope = scope("mapped-broker-id");
            for (int run : new int[] { 1, 2 }) {
                var broker = attributeBroker("ATTRIBUTE", "employee-123");
                var mapper = new org.keycloak.models.IdentityProviderMapperModel();
                String prefix = changed && run == 2 ? "changed-" : "stable-";
                mapper.setConfig(Map.of("template", prefix + "${ATTRIBUTE.urn:example:employee-id}", "target", "BROKER_ID"));
                new org.keycloak.broker.saml.mappers.UsernameTemplateMapper()
                        .preprocessFederatedIdentity(null, null, mapper, broker);
                record(probes, scope, run, broker, "login");
            }
            assertEquals(changed ? Verdict.TRANSIENT_CONFIRMED : Verdict.STABLE_CONFIRMED,
                    probes.read(scope).getVerdict());
            assertEquals(!changed, ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    private static BrokeredIdentityContext attributeBroker(String type, String... values) throws Exception {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("saml");
        provider.setEnabled(true);
        provider.getConfig().put("principalType", type);
        provider.getConfig().put("principalAttribute", "ATTRIBUTE".equals(type) ? "urn:example:employee-id" : "employeeId");
        // The native broker selects this attribute as its ID before entering the first-login flow.
        String brokerId = values.length == 1 && values[0] != null && !values[0].isBlank()
                ? values[0] : "employee-123";
        BrokeredIdentityContext broker = new BrokeredIdentityContext(brokerId, provider);
        broker.setEmail("same@example.test");
        AssertionType assertion = new AssertionType("a", DatatypeFactory.newInstance().newXMLGregorianCalendar());
        SubjectType subject = new SubjectType();
        SubjectType.STSubType subtype = new SubjectType.STSubType();
        NameIDType name = new NameIDType();
        name.setValue("random-nameid");
        name.setFormat(URI.create("urn:oasis:names:tc:SAML:2.0:nameid-format:transient"));
        subtype.addBaseID(name); subject.setSubType(subtype); assertion.setSubject(subject);
        AttributeType attribute = new AttributeType("urn:example:employee-id");
        attribute.setFriendlyName("employeeId");
        for (String value : values) attribute.addAttributeValue(value);
        AttributeStatementType statement = new AttributeStatementType();
        statement.addAttribute(new AttributeStatementType.ASTChoiceType(attribute));
        assertion.addStatement(statement);
        broker.getContextData().put(SAMLEndpoint.SAML_ASSERTION, assertion);
        return broker;
    }

    private static ProbeStore probes() {
        return new ProbeStore(memorySession(new HashMap<>()));
    }

    private static ProbeScope scope(String generation) {
        return new ProbeScope("realm", "link", 1, generation, "provider", "a".repeat(64));
    }

    private static IdentityProviderSetupProbeResult record(ProbeStore probes, ProbeScope scope, int run,
            BrokeredIdentityContext broker, String prompt) {
        return probes.recordScoped(scope, run, broker.getIdpConfig().getProviderId(),
                broker.getIdpConfig().getConfig().get("nameIDPolicyFormat"),
                SetupProbeAuthenticator.probePayload(broker, session(prompt)), true);
    }

    private static void returnedNameId(BrokeredIdentityContext broker, String format, String value) {
        var assertion = (AssertionType) broker.getContextData().get(SAMLEndpoint.SAML_ASSERTION);
        var name = (NameIDType) assertion.getSubject().getSubType().getBaseID();
        name.setFormat(URI.create(format));
        name.setValue(value);
    }

    private static KeycloakSession memorySession(Map<String, Map<String, String>> values) {
        SingleUseObjectProvider memory = (SingleUseObjectProvider) Proxy.newProxyInstance(
                SingleUseObjectProvider.class.getClassLoader(), new Class<?>[] { SingleUseObjectProvider.class },
                (proxy, method, args) -> switch (method.getName()) {
                    case "get" -> values.get(args[0]);
                    case "remove" -> values.remove(args[0]);
                    case "contains" -> values.containsKey(args[0]);
                    case "putIfAbsent" -> {
                        if (values.containsKey(args[0])) yield false;
                        values.put((String) args[0], Map.of()); yield true;
                    }
                    case "put" -> { values.put((String) args[0], new HashMap<>((Map<String, String>) args[2])); yield null; }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[] { KeycloakSession.class }, (proxy, method, args) -> {
                    if (method.getName().equals("getProvider") && args[0] == SingleUseObjectProvider.class) return memory;
                    throw new UnsupportedOperationException(method.getName());
                });
    }

    @Test
    public void returnedAssertionFormatOverridesRequestedPersistentPolicy() throws Exception {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("saml");
        provider.setEnabled(true);
        provider.getConfig().put("nameIDPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        BrokeredIdentityContext broker = new BrokeredIdentityContext("subject", provider);
        AssertionType assertion = new AssertionType("assertion", DatatypeFactory.newInstance().newXMLGregorianCalendar());
        SubjectType subject = new SubjectType();
        SubjectType.STSubType subtype = new SubjectType.STSubType();
        NameIDType name = new NameIDType();
        name.setValue("subject");
        name.setFormat(URI.create("urn:oasis:names:tc:SAML:2.0:nameid-format:transient"));
        subtype.addBaseID(name);
        subject.setSubType(subtype);
        assertion.setSubject(subject);
        broker.getContextData().put(SAMLEndpoint.SAML_ASSERTION, assertion);

        ProbeStore probes = probes();
        ProbeScope scope = scope("returned-format");
        assertEquals(Verdict.TRANSIENT_FORMAT, record(probes, scope, 1, broker, "login select_account").getVerdict());
        returnedNameId(broker, PERSISTENT, "subject");
        assertEquals(Verdict.TRANSIENT_FORMAT, record(probes, scope, 2, broker, "login select_account").getVerdict());
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
    }

    @Test
    public void missingAssertionCannotSupplyAnIdentityFromTheBrokerIdAlone() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("saml");
        provider.setEnabled(true);
        BrokeredIdentityContext broker = new BrokeredIdentityContext("subject", provider);
        ProbeStore probes = probes();
        ProbeScope scope = scope("missing-assertion");
        assertEquals("invalid_identifier", record(probes, scope, 1, broker, "login").getMessageCode());
        assertNull(record(probes, scope, 2, broker, "login"));
        assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
    }

    @Test
    public void oidcProviderPromptOverrideCannotSatisfyFreshAuthenticationRequest() {
        for (int unforcedRun : new int[] { 1, 2 }) {
            ProbeStore probes = probes();
            ProbeScope scope = scope("prompt-override");
            for (int run : new int[] { 1, 2 }) {
                var broker = oidcBroker();
                broker.getIdpConfig().getConfig().put("prompt", run == unforcedRun ? "none" : "login");
                record(probes, scope, run, broker, "login");
            }
            assertEquals(unforcedRun == 1 ? "first_login_reauthentication_required"
                    : "second_login_reauthentication_required", probes.read(scope).getMessageCode());
            assertFalse(ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
        }
    }

    @Test
    public void strictOidcPairUsesEffectiveUpstreamPromptForFreshAuthenticationRequest() {
        String[][] prompts = { { "login", null }, { " ", "login" }, { "", "login" }, { null, "select_account" } };
        boolean[] expected = { true, false, true, false };
        for (int i = 0; i < prompts.length; i++) {
            ProbeStore probes = probes();
            ProbeScope scope = scope("effective-prompt");
            var broker = oidcBroker();
            if (prompts[i][0] != null) broker.getIdpConfig().getConfig().put("prompt", prompts[i][0]);
            record(probes, scope, 1, broker, prompts[i][1]);
            record(probes, scope, 2, broker, prompts[i][1]);
            assertEquals(expected[i], ProbeActivationPolicy.isSuccessful(probes.read(scope), true));
            assertEquals(expected[i] ? "stable_confirmed" : "first_login_reauthentication_required",
                    probes.read(scope).getMessageCode());
        }
    }

    private static BrokeredIdentityContext oidcBroker() {
        IdentityProviderModel provider = new IdentityProviderModel();
        provider.setProviderId("oidc");
        provider.setEnabled(true);
        return new BrokeredIdentityContext("subject", provider);
    }

    private static AuthenticationSessionModel session(String prompt) {
        return (AuthenticationSessionModel) Proxy.newProxyInstance(
                AuthenticationSessionModel.class.getClassLoader(), new Class<?>[] { AuthenticationSessionModel.class },
                (proxy, method, args) -> {
                    if (method.getName().equals("getClientNote") && args[0].equals("prompt")) return prompt;
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
