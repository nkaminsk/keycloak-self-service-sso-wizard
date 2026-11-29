package us.illimite.keycloak.idpsetup.providers.broker;

import java.util.Objects;
import java.util.function.Function;
import jakarta.ws.rs.ForbiddenException;
import org.keycloak.broker.provider.*;
import org.keycloak.common.util.Time;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.providers.authentication.SetupProbeFlow;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.services.probes.ProbeAttemptService;
import us.illimite.keycloak.idpsetup.services.probes.ProbeConfigurationFingerprint;
import us.illimite.keycloak.idpsetup.services.registration.SetupTestClient;

/** Admission before native broker user lookup/linking, independent of first-broker-login execution. */
final class DraftBrokerGuard {
    private final KeycloakSession session;
    private final IdentityProviderModel configured;
    private final Function<String, IdentityProviderSetupLink> links;

    DraftBrokerGuard(KeycloakSession session, IdentityProviderModel configured) {
        this(session, configured, new SetupLinkRepository(session)::getById);
    }
    DraftBrokerGuard(KeycloakSession session, IdentityProviderModel configured,
            Function<String, IdentityProviderSetupLink> links) {
        this.session = session; this.configured = configured; this.links = links;
    }
    static boolean draft(IdentityProviderModel provider) {
        return provider.getConfig().containsKey(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY);
    }
    void require(AuthenticationSessionModel auth) {
        // Attempts issued before an upgrade must not reach the retired realm-key signing path.
        if ("oidc".equals(configured.getProviderId())
                && "private_key_jwt".equals(configured.getConfig().get("clientAuthMethod"))) throw denied();
        if (auth == null || auth.getClient() == null
                || !SetupTestClient.CLIENT_ID.equals(auth.getClient().getClientId())
                || auth.getAuthenticatedUser() != null
                || auth.getAuthNote("LINKING_IDENTITY_PROVIDER") != null
                || auth.getAuthNote("kc_action_linking_identity_provider") != null) throw denied();
        RealmModel realm = session.getContext().getRealm();
        String linkId = configured.getConfig().get(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY);
        IdentityProviderSetupLink link = links.apply(linkId);
        int now = Time.currentTime();
        if (link == null || !Objects.equals(realm.getId(), link.getRealmId())
                || link.getExpiresAt() <= now || link.getSessionExpiresAt() == null || link.getSessionExpiresAt() <= now
                || link.getStatus() == null || !link.getStatus().acceptsProbe()) throw denied();
        IdentityProviderModel current = session.identityProviders().getByAlias(configured.getAlias());
        var flow = realm.getFlowByAlias(SetupProbeFlow.FLOW_ALIAS);
        if (current == null || flow == null || !current.isEnabled() || !Boolean.TRUE.equals(current.isHideOnLogin())
                || !current.getOrganizationIds().isEmpty()
                || !Objects.equals(linkId, current.getConfig().get(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY))
                || !Objects.equals(configured.getInternalId(), current.getInternalId())
                || !Objects.equals(link.getPendingProviderInternalId(), current.getInternalId())
                || !Objects.equals(link.getPendingIdentityProviderAlias(), current.getAlias())
                || !Objects.equals(current.getFirstBrokerLoginFlowId(), flow.getId())
                || !SetupProbeFlow.isProbeOnly(realm, flow)
                || link.getDraftRevision() < 1 || link.getProbeGeneration() == null) throw denied();
        String digest = ProbeConfigurationFingerprint.compute(current,
                session.identityProviders().getMappersByAliasStream(current.getAlias()));
        if (!Objects.equals(link.getTestConfigurationDigest(), digest)) throw denied();
        var scope = new ProbeScope(realm.getId(), linkId, link.getDraftRevision(), link.getProbeGeneration(),
                current.getInternalId(), digest);
        if (!new ProbeAttemptService(session).matchesCurrent(auth.getClientNote(OIDCLoginProtocol.STATE_PARAM), scope)) throw denied();
    }
    void requireUnlinked(BrokeredIdentityContext broker) {
        require(broker.getAuthenticationSession());
        if (broker.getIdpConfig() == null
                || !Objects.equals(configured.getInternalId(), broker.getIdpConfig().getInternalId())
                || linked(broker.getId(), broker.getUsername())
                || (broker.getLegacyId() != null && !Objects.equals(broker.getLegacyId(), broker.getId())
                    && linked(broker.getLegacyId(), broker.getUsername()))) throw denied();
    }
    private boolean linked(String externalId, String username) {
        return session.users().getUserByFederatedIdentity(session.getContext().getRealm(),
                new FederatedIdentityModel(configured.getAlias(), externalId, username)) != null;
    }
    UserAuthenticationIdentityProvider.AuthenticationCallback wrap(UserAuthenticationIdentityProvider.AuthenticationCallback callback) {
        return new UserAuthenticationIdentityProvider.AuthenticationCallback() {
            @Override public AuthenticationSessionModel getAndVerifyAuthenticationSession(String state) {
                AuthenticationSessionModel auth = callback.getAndVerifyAuthenticationSession(state);
                require(auth);
                return auth;
            }
            @Override public jakarta.ws.rs.core.Response authenticated(BrokeredIdentityContext broker) {
                requireUnlinked(broker);
                return callback.authenticated(broker);
            }
            @Override public jakarta.ws.rs.core.Response retryLogin(UserAuthenticationIdentityProvider<?> provider, AuthenticationSessionModel auth) {
                require(auth); return callback.retryLogin(provider, auth);
            }
            @Override public jakarta.ws.rs.core.Response cancelled(IdentityProviderModel provider) { return callback.cancelled(provider); }
            @Override public jakarta.ws.rs.core.Response error(IdentityProviderModel provider, String error) { return callback.error(provider, error); }
        };
    }
    private static ForbiddenException denied() { return new ForbiddenException("Setup probe admission denied"); }
}
