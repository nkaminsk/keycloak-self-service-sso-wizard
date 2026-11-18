/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.auth;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.utils.JsonUtils;
import org.keycloak.util.JsonSerialization;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.broker.saml.SAMLEndpoint;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.urls.UrlType;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.util.TokenUtil;

import us.illimite.keycloak.idpsetup.probe.ProbePayload;
import us.illimite.keycloak.idpsetup.probe.ProbeDetails;
import us.illimite.keycloak.idpsetup.probe.ProbeStore;
import us.illimite.keycloak.idpsetup.probe.ProbeAttemptService;
import us.illimite.keycloak.idpsetup.probe.ProbeScope;
import us.illimite.keycloak.idpsetup.probe.ProbeConfigurationFingerprint;
import us.illimite.keycloak.idpsetup.jpa.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.model.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.probe.ProbeActivityRecorder;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupService;
import us.illimite.keycloak.idpsetup.profile.SetupPolicy;
import us.illimite.keycloak.idpsetup.profile.SetupMappingSelection;
import us.illimite.keycloak.idpsetup.profile.MappingSourceNames;
import us.illimite.keycloak.idpsetup.profile.RequiredClaimEvaluator;
import us.illimite.keycloak.idpsetup.profile.SetupProfileService;

/**
 * First Broker Login authenticator bound to self-service <em>draft</em> identity providers. A draft provider is
 * hidden and only reachable through the setup wizard's test URL, so any brokered login through it is a
 * configuration probe, never a real sign-in. This authenticator captures just enough to judge whether the
 * provider returns a stable subject identifier (the transient-identifier check) and then redirects the browser
 * back to the wizard <b>without creating or linking any user</b> — by challenging out of the flow before the
 * user-creation authenticators run.
 *
 * @see ProbeStore
 */
public class SetupProbeAuthenticator implements Authenticator {

    static final SetupProbeAuthenticator INSTANCE = new SetupProbeAuthenticator();

    /** Query flag the wizard shell recognises to show a "test complete, return to the setup window" view. */
    private static final String PROBE_COMPLETE_QUERY = "probe";
    private static final String PROBE_CONSUMED_NOTE = "idp-setup-probe-consumed";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("true".equals(authSession.getAuthNote(PROBE_CONSUMED_NOTE))) {
            context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
            return;
        }
        SerializedBrokeredIdentityContext serializedCtx =
                SerializedBrokeredIdentityContext.readFromAuthenticationSession(authSession, AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
        if (serializedCtx == null) {
            context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
            return;
        }

        BrokeredIdentityContext brokerContext = serializedCtx.deserialize(context.getSession(), authSession);
        IdentityProviderModel idpConfig = brokerContext.getIdpConfig();
        String linkId = idpConfig == null || idpConfig.getConfig() == null
                ? null : idpConfig.getConfig().get(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY);
        if (linkId == null) {
            context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
            return;
        }

        String providerType = idpConfig.getProviderId();
        String configNameIdFormat = idpConfig.getConfig().get(SAMLIdentityProviderConfig.NAME_ID_POLICY_FORMAT);

        SetupLinkRepository links = new SetupLinkRepository(context.getSession());
        var link = links.getById(linkId);
        IdentityProviderModel nativeProvider = context.getSession().identityProviders().getByAlias(idpConfig.getAlias());
        ProbeScope scope = null;
        if (link != null && context.getRealm().getId().equals(link.getRealmId())
                && (link.getStatus() == IdentityProviderSetupStatus.TEST_STARTED
                    || link.getStatus() == IdentityProviderSetupStatus.TEST_SUCCEEDED)
                && nativeProvider != null && nativeProvider.isEnabled() && Boolean.TRUE.equals(nativeProvider.isHideOnLogin())
                && nativeProvider.getOrganizationIds().isEmpty() && linkId.equals(nativeProvider.getConfig().get(IdentityProviderSetupService.SETUP_LINK_ID_CONFIG_KEY))
                && java.util.Objects.equals(link.getPendingIdentityProviderAlias(), nativeProvider.getAlias())
                && java.util.Objects.equals(link.getPendingProviderInternalId(), nativeProvider.getInternalId())
                && java.util.Objects.equals(idpConfig.getInternalId(), nativeProvider.getInternalId())
                && java.util.Objects.equals(nativeProvider.getFirstBrokerLoginFlowId(),
                        SetupProbeFlow.ensureFlow(context.getSession(), context.getRealm()).getId())
                && link.getDraftRevision() > 0 && link.getProbeGeneration() != null) {
            String digest = ProbeConfigurationFingerprint.compute(nativeProvider,
                    context.getSession().identityProviders().getMappersByAliasStream(nativeProvider.getAlias()));
            if (digest.equals(link.getTestConfigurationDigest())) {
                scope = new ProbeScope(link.getRealmId(), linkId, link.getDraftRevision(), link.getProbeGeneration(),
                        nativeProvider.getInternalId(), digest);
            }
        }
        var attempt = consumeCurrentAttempt(new ProbeAttemptService(context.getSession()), link, scope,
                authSession.getClientNote(OIDCLoginProtocol.STATE_PARAM));
        if (attempt.isEmpty()) {
            authSession.setAuthNote(PROBE_CONSUMED_NOTE, "true");
            authSession.removeAuthNote(AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
            context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
            return;
        }
        boolean requireTwoSuccessfulTests = link != null && link.isRequireTwoSuccessfulTests();
        ProbePayload payload = probePayload(brokerContext, authSession);
        RequiredClaimEvaluator.Result requiredClaims = null;
        if (link != null && (link.getProfileId() != null || link.getPolicySnapshotJson() != null)) {
            try {
                SetupPolicy policy = SetupPolicy.parse(link.getPolicySnapshotJson());
                if (!policy.hash().equals(link.getPolicyHash())) throw new IllegalArgumentException("Invalid policy snapshot");
                if (link.getProfileId() != null || !policy.additionalMappings().isEmpty()) {
                    new SetupProfileService(context.getSession(), context.getRealm()).validateSnapshot(policy, link.getProfileId() != null);
                    var protocol = SetupPolicy.Protocol.valueOf(providerType);
                    var nativeMappers = context.getSession().identityProviders().getMappersByAliasStream(nativeProvider.getAlias()).toList();
                    if (link.isSecurityUpdate()) nativeMappers = us.illimite.keycloak.idpsetup.protocol.MaintenanceDelta.profileMappers(policy, providerType, nativeMappers);
                    List<SetupMappingSelection.Selection> selections = SetupMappingSelection.fromNative(policy, protocol,
                            nativeMappers,
                            policy.allMappings().stream().map(SetupPolicy.MappingRule::target).collect(Collectors.toSet()), link.getProfileId() != null);
                    requiredClaims = evaluateRequiredClaims(selections, brokerContext);
                }
            } catch (RuntimeException e) {
                // The probe always ends here without a user write. Invalid authority cannot become a passing test.
                requiredClaims = new RequiredClaimEvaluator.Result(false, List.of());
            }
        }

        ProbeDetails details = null;
        try { details = ProbeDetails.capture(brokerContext, payload, attempt.orElseThrow().run()); }
        catch (RuntimeException ignored) { /* A diagnostic preview is independent of authentication proof. */ }
        IdentityProviderSetupProbeResult result = new ProbeStore(context.getSession())
                .recordScoped(scope, attempt.orElseThrow().run(), providerType, configNameIdFormat,
                        payload, requireTwoSuccessfulTests, requiredClaims, details);
        // The cluster-safe claim covers concurrent refreshes. Keep a session marker and remove the raw
        // broker context too, so this callback cannot count again after the short-lived claim expires.
        authSession.setAuthNote(PROBE_CONSUMED_NOTE, "true");
        authSession.removeAuthNote(AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
        new ProbeActivityRecorder(context.getSession()).record(link, scope, result);

        // Redirect back to the wizard and suspend the flow here: the user-federation authenticators never run,
        // so no user is created or linked. The original setup window polls the probe-result endpoint for the verdict.
        context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
    }

    /** A first successful optional run may advance the link before its separately issued second callback. */
    static Optional<ProbeAttemptService.Attempt> consumeCurrentAttempt(ProbeAttemptService attempts,
            IdentityProviderSetupLink link, ProbeScope scope, String originalState) {
        if (link == null || scope == null || (link.getStatus() != IdentityProviderSetupStatus.TEST_STARTED
                && link.getStatus() != IdentityProviderSetupStatus.TEST_SUCCEEDED)) return Optional.empty();
        var attempt = attempts.consume(originalState, scope);
        if (link.getStatus() == IdentityProviderSetupStatus.TEST_SUCCEEDED
                && attempt.isPresent() && attempt.orElseThrow().run() != 2) return Optional.empty();
        return attempt;
    }

    static ProbePayload probePayload(BrokeredIdentityContext brokerContext, AuthenticationSessionModel authSession) {
        String actualFormat = null;
        boolean saml = "saml".equals(brokerContext.getIdpConfig().getProviderId());
        String principalType = new SAMLIdentityProviderConfig(brokerContext.getIdpConfig()).getPrincipalType().name();
        boolean nameIdPrincipal = "SUBJECT".equals(principalType);
        String selectedSubject = brokerContext.getId();
        Object assertionData = brokerContext.getContextData().get(SAMLEndpoint.SAML_ASSERTION);
        if (assertionData instanceof AssertionType assertion && assertion.getSubject() != null
                && assertion.getSubject().getSubType() != null
                && assertion.getSubject().getSubType().getBaseID() instanceof NameIDType nameId
                && nameId.getFormat() != null) {
            actualFormat = nameId.getFormat().toString();
        }
        if (saml) {
            selectedSubject = assertionData instanceof AssertionType assertion
                    ? verifiedSamlPrincipal(assertion, brokerContext, principalType) : null;
        }
        String effectivePrompt = authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
        if ("oidc".equals(brokerContext.getIdpConfig().getProviderId())) {
            String configuredPrompt = brokerContext.getIdpConfig().getConfig().get("prompt");
            if (configuredPrompt != null && !configuredPrompt.isEmpty()) {
                // Match AbstractOAuth2IdentityProvider: a static nonempty prompt replaces the client note.
                effectivePrompt = configuredPrompt;
            }
        }
        boolean forced = TokenUtil.hasPrompt(effectivePrompt, OIDCLoginProtocol.PROMPT_VALUE_LOGIN);
        return new ProbePayload(selectedSubject, brokerContext.getEmail(), actualFormat, forced, nameIdPrincipal);
    }

    /** Keycloak has already verified the token/assertion before this first-broker-login flow runs. */
    static RequiredClaimEvaluator.Result evaluateRequiredClaims(List<SetupMappingSelection.Selection> selections,
            BrokeredIdentityContext brokerContext) {
        if ("oidc".equals(brokerContext.getIdpConfig().getProviderId())) {
            Map<String, Object> claims = new HashMap<>();
            for (var selection : selections) {
                if (selection.source().kind() != SetupPolicy.SourceKind.OIDC_CLAIM) continue;
                String path = MappingSourceNames.nativeOidcClaim(selection.source().name());
                Object value = AbstractClaimMapper.getClaimValue(brokerContext, path);
                if (value == null) value = standardVerifiedIdClaim(brokerContext, path);
                if (value != null) claims.put(selection.source().name(), value);
            }
            return RequiredClaimEvaluator.evaluate(selections, claims, null);
        }
        Object raw = brokerContext.getContextData().get(SAMLEndpoint.SAML_ASSERTION);
        if (!(raw instanceof AssertionType assertion)) return RequiredClaimEvaluator.evaluate(selections, null, List.of());
        List<RequiredClaimEvaluator.SamlAttribute> attributes = new ArrayList<>();
        assertion.getAttributeStatements().forEach(statement -> statement.getAttributes().forEach(choice -> {
            var attribute = choice.getAttribute();
            if (attribute != null) attributes.add(new RequiredClaimEvaluator.SamlAttribute(attribute.getName(),
                    attribute.getFriendlyName(), attribute.getAttributeValue()));
        }));
        return RequiredClaimEvaluator.evaluate(selections, null, attributes);
    }

    private static Object standardVerifiedIdClaim(BrokeredIdentityContext brokerContext, String claim) {
        Object token = brokerContext.getContextData().get(OIDCIdentityProvider.VALIDATED_ID_TOKEN);
        if (!(token instanceof JsonWebToken verified)) return null;
        Object current = JsonSerialization.mapper.convertValue(verified, Map.class);
        for (String part : JsonUtils.splitClaimPath(claim)) {
            if (!(current instanceof Map<?, ?> values)) return null;
            current = values.get(part);
        }
        return current;
    }

    /** Match Keycloak's identity source, rejecting ambiguous values rather than accepting its first match. */
    private static String verifiedSamlPrincipal(AssertionType assertion, BrokeredIdentityContext broker, String type) {
        String value = null;
        if ("SUBJECT".equals(type)) {
            if (assertion.getSubject() != null && assertion.getSubject().getSubType() != null
                    && assertion.getSubject().getSubType().getBaseID() instanceof NameIDType name) {
                value = name.getValue();
            }
        } else if ("ATTRIBUTE".equals(type) || "FRIENDLY_ATTRIBUTE".equals(type)) {
            String requested = broker.getIdpConfig().getConfig().get("principalAttribute");
            if (requested == null || requested.isBlank()) return null;
            var attributes = assertion.getAttributeStatements().stream()
                    .flatMap(statement -> statement.getAttributes().stream())
                    .map(choice -> choice.getAttribute()).filter(java.util.Objects::nonNull)
                    .filter(attribute -> requested.equals("ATTRIBUTE".equals(type)
                            ? attribute.getName() : attribute.getFriendlyName())).toList();
            if (attributes.size() != 1 || attributes.get(0).getAttributeValue().size() != 1) return null;
            Object raw = attributes.get(0).getAttributeValue().get(0);
            value = raw == null ? null : raw.toString();
        }
        // Existing owner-configured mappers may transform BROKER_ID before this flow runs. Compare the
        // final key normal login uses, while still requiring one nonblank value from the selected source.
        String effective = broker.getId();
        return value != null && !value.isBlank() && effective != null && !effective.isBlank() ? effective : null;
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.challenge(Response.seeOther(buildProbeCompleteUri(context.getSession(), context.getRealm())).build());
    }

    private static URI buildProbeCompleteUri(KeycloakSession session, RealmModel realm) {
        URI baseUri = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        return KeycloakUriBuilder.fromUri(baseUri)
                .path("realms/{realm}/idp-setup")
                .queryParam(PROBE_COMPLETE_QUERY, "complete")
                .build(realm.getName());
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
