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
package us.illimite.keycloak.idpsetup.services.invitations;

import java.util.List;
import java.util.Objects;
import java.util.Set;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.common.util.Time;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest.ProvisioningOffer;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.ProvisioningIssuedRepresentation;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.repositories.connections.NativeIdentityProviderRepository;
import us.illimite.keycloak.idpsetup.repositories.connections.TargetUpdateGuardRepository;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.security.TargetFingerprint;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;
import us.illimite.keycloak.scim.config.ProvisioningFeature;
import us.illimite.keycloak.scim.errors.ManagementException;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScopes;
import us.illimite.keycloak.scim.services.ConnectionProvisioning;

/** Issues the optional directory credential after rechecking the invitation and native target under lock. */
public final class SetupLinkProvisioningService {
    private final KeycloakSession session;
    private final String realmId;

    public SetupLinkProvisioningService(KeycloakSession session) {
        this.session = session;
        this.realmId = session.getContext().getRealm().getId();
    }

    private IdentityProviderSetupLink inRealm(IdentityProviderSetupLink link) {
        if (link == null || !realmId.equals(link.getRealmId())) {
            throw new IdentityProviderSetupException("not_found", "Setup link not found", Status.NOT_FOUND);
        }
        return link;
    }

    void attachOffer(IdentityProviderSetupLink link, ProvisioningOffer offer, SetupLinkActor actor) {
        SetupLinkPurpose purpose = link.getPurpose();
        int days = validateProvisioningOffer(offer, purpose,
                link.getOrganizationIds().size(), actor,
                ProvisioningFeature.available(session));
        if (purpose == SetupLinkPurpose.PROVISION && new ConnectionProvisioning(session)
                .lockActiveForProvider(link.getTargetProviderInternalId()))
            throw new IdentityProviderSetupException("provisioning_already_enabled",
                    "Provisioning is already on for this connection", Status.CONFLICT);
        link.setProvisioningOffered(true);
        link.setProvisioningScopes(ProvisioningScopes.format(provisioningScopes(offer)));
        link.setProvisioningTokenDays(days);
    }

    /**
     * Provisioning is offered on new connections, or added to an existing one, when the connection is realm-wide or
     * for exactly one organization, by issuers holding native realm, identity-provider and user management, and only
     * when the deployment enabled it.
     *
     * @return the token lifetime in days (default 365)
     */
    static int validateProvisioningOffer(ProvisioningOffer offer,
            SetupLinkPurpose purpose, int organizationCount, SetupLinkActor actor, boolean featureEnabled) {
        if (!featureEnabled) throw new IdentityProviderSetupException("provisioning_unavailable",
                "Provisioning is not enabled on this server", Status.NOT_FOUND);
        if ((purpose != SetupLinkPurpose.CREATE && purpose != SetupLinkPurpose.PROVISION) || organizationCount > 1)
            throw new IdentityProviderSetupException("provisioning_scope_unsupported",
                    "Provisioning requires a realm-wide connection or one for exactly one organization", Status.BAD_REQUEST);
        if (!actor.platformAdmin() || !actor.userManager())
            throw new IdentityProviderSetupException("provisioning_access_denied",
                    "Offering provisioning requires realm, identity-provider and user management", Status.FORBIDDEN);
        int days = offer.getTokenLifetimeDays() == null ? 365 : offer.getTokenLifetimeDays();
        if (days < 1 || days > 366) throw new IdentityProviderSetupException("invalid_provisioning_lifetime",
                "Token lifetime must be 1 to 366 days", Status.BAD_REQUEST);
        return days;
    }

    static Set<String> provisioningScopes(ProvisioningOffer offer) {
        if (offer.getScopes() == null) return ProvisioningScopes.DEFAULT;
        try {
            return ProvisioningScopes.validate(offer.getScopes());
        } catch (ProvisioningException e) {
            throw new IdentityProviderSetupException("invalid_provisioning_scopes",
                    "Choose known provisioning scopes, including at least one for users", Status.BAD_REQUEST);
        }
    }

    static List<String> scopeList(IdentityProviderSetupLink link) {
        return ProvisioningScopes.parse(link.getProvisioningScopes())
                .stream().sorted().toList();
    }

    /** An "add provisioning" link exists only to offer provisioning. */
    static void requireProvisioningPurpose(SetupLinkPurpose purpose,
            ProvisioningOffer offer) {
        if (purpose == SetupLinkPurpose.PROVISION && offer == null)
            throw new IdentityProviderSetupException("provisioning_required",
                    "An add-provisioning link must include the provisioning offer", Status.BAD_REQUEST);
    }

    /** Add-on refusals become conflicts the recipient can act on; the add-on's own codes are not exposed. */
    static IdentityProviderSetupException provisioningFailure(RuntimeException cause) {
        String code = cause.getMessage();
        if ("provisioning_already_enabled".equals(code))
            return new IdentityProviderSetupException(code, "Provisioning is already on for this connection", Status.CONFLICT);
        if ("provisioning_connection_limit".equals(code))
            return new IdentityProviderSetupException("provisioning_limit_reached",
                    "This connection has reached its provisioning limit. Contact the person who sent this link.",
                    Status.CONFLICT);
        return new IdentityProviderSetupException("provisioning_failed",
                "Provisioning could not be turned on for this connection", Status.CONFLICT);
    }

    /** A link offers provisioning only while the deployment still enables it. */
    static boolean provisioningOffered(IdentityProviderSetupLink link, boolean featureEnabled) {
        return featureEnabled && link.isProvisioningOffered() && link.getProvisioningWithdrawnAt() == null
                && (link.getPurpose() == SetupLinkPurpose.CREATE || link.getPurpose() == SetupLinkPurpose.PROVISION);
    }

    /** Provisioning is turned on once, from a live provision-only link or an activated create link. */
    static void requireProvisioningReady(IdentityProviderSetupLink link, boolean featureEnabled, int now) {
        if (!featureEnabled || !link.isProvisioningOffered())
            throw new IdentityProviderSetupException("provisioning_unavailable",
                    "Provisioning is not available for this setup link", Status.NOT_FOUND);
        if (link.getProvisioningWithdrawnAt() != null)
            throw new IdentityProviderSetupException("provisioning_withdrawn",
                    "The issuer withdrew this provisioning offer", Status.CONFLICT);
        if (link.getProvisioningConnectionId() != null)
            throw new IdentityProviderSetupException("provisioning_already_enabled",
                    "Provisioning is already on for this connection", Status.CONFLICT);
        // A new connection must be activated first; an existing one is ready while its add-provisioning link is live.
        IdentityProviderSetupStatus ready = link.getPurpose() == SetupLinkPurpose.PROVISION
                ? IdentityProviderSetupStatus.ACTIVE : IdentityProviderSetupStatus.ACTIVATED;
        if ((link.getPurpose() != SetupLinkPurpose.CREATE && link.getPurpose() != SetupLinkPurpose.PROVISION)
                || link.getStatus() != ready || link.getExpiresAt() <= now)
            throw new IdentityProviderSetupException("provisioning_not_ready",
                    "Activate single sign-on before turning on provisioning", Status.CONFLICT);
    }

    /**
     * Creates the SCIM connection for the connection this link activated and reveals its token once. The link row is
     * locked so concurrent requests cannot issue a second token.
     */
    public ProvisioningIssuedRepresentation acceptOffer(String linkId) {
        boolean featureEnabled = ProvisioningFeature.available(session);
        SetupLinkRepository links = new SetupLinkRepository(session);
        var unlocked = inRealm(linkId == null ? null : links.getById(linkId));
        requireProvisioningReady(unlocked, featureEnabled, Time.currentTime());
        IdentityProviderSetupLink link = inRealm(links.lockById(linkId));
        requireProvisioningReady(link, featureEnabled, Time.currentTime());
        boolean existingConnection = link.getPurpose() == SetupLinkPurpose.PROVISION;
        String providerId = existingConnection ? link.getTargetProviderInternalId() : link.getPendingProviderInternalId();
        if (providerId == null) {
            throw new IdentityProviderSetupException("conflict", "The activated connection is unavailable", Status.CONFLICT);
        }
        if (!new NativeIdentityProviderRepository(session).lockTarget(realmId, providerId)) {
            throw new IdentityProviderSetupException("conflict", "Target connection no longer exists", Status.CONFLICT);
        }
        IdentityProviderModel provider = session.getProvider(IdentityProviderStorageProvider.class, "jpa").getById(providerId);
        if (provider == null || !provider.isEnabled() || (provider.getConfig() != null
                && provider.getConfig().containsKey(IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY))) {
            throw new IdentityProviderSetupException("provisioning_not_ready",
                    "The activated connection is unavailable", Status.CONFLICT);
        }
        if (!Objects.equals(link.getTargetProviderFingerprint(), targetFingerprint(session, provider))
                || !Objects.equals(link.getTargetUpdateRevision(),
                        new TargetUpdateGuardRepository(session).snapshot(realmId, providerId)))
            throw new IdentityProviderSetupException("provisioning_target_changed",
                    "The connection changed; ask the issuer for a new provisioning link", Status.CONFLICT);
        ConnectionProvisioning.Issued issued;
        try {
            issued = new ConnectionProvisioning(session).provision(
                    link.getOrganizationId(), provider,
                    ProvisioningScopes.parse(link.getProvisioningScopes()),
                    link.getProvisioningTokenDays() == null ? 365 : link.getProvisioningTokenDays());
        } catch (ProvisioningException | ManagementException e) {
            throw provisioningFailure(e);
        }
        link.setProvisioningConnectionId(issued.connectionId());
        if (existingConnection) {
            link.setStatus(IdentityProviderSetupStatus.ACTIVATED);
            link.setUsedAt(Time.currentTime());
        }
        links.update(link);
        new SetupAuditService(session).recordForLink(link, SetupAuditEventType.PROVISIONING_ENABLED, null,
                SetupAuditService.Outcome.SUCCESS, null);
        return new ProvisioningIssuedRepresentation(
                issued.connectionId(), issued.scimBaseUrl(), issued.token(), issued.expiresAt());
    }

    /** Provisioning pins the provider and its native scope regardless of other connections in the organization. */
    static String targetFingerprint(KeycloakSession session, IdentityProviderModel provider) {
        var providers = session.getProvider(IdentityProviderStorageProvider.class, "jpa");
        try (var mappers = providers.getMappersByAliasStream(provider.getAlias())) {
            return TargetFingerprint.compute(provider, mappers, List.of());
        }
    }
}
