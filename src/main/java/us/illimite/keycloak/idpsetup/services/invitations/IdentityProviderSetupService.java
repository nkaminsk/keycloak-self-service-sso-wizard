/*
 * Copyright 2025 illimitÃ©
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

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelValidationException;
import org.keycloak.models.OrganizationDomainModel;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.RepresentationToModel;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.jobs.SetupMaintenance;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupActivationRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupActivationResponse;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupContextRepresentation;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftCorrectionRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftResponse;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftView;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupLinkRepresentation;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupProbeResult;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupStatus;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupTestResponse;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderTargetSummary;
import us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest;
import us.illimite.keycloak.idpsetup.models.api.OrganizationSummary;
import us.illimite.keycloak.idpsetup.models.api.PagedConnections;
import us.illimite.keycloak.idpsetup.models.api.PagedSetupLinks;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.api.TargetInspection;
import us.illimite.keycloak.idpsetup.models.audit.SetupAuditEventType;
import us.illimite.keycloak.idpsetup.models.catalog.ConnectionCatalogFilter;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.pagination.PageRequest;
import us.illimite.keycloak.idpsetup.models.probes.ProbeScope;
import us.illimite.keycloak.idpsetup.models.profiles.MappingSourceNames;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.MaintenanceCapability;
import us.illimite.keycloak.idpsetup.providers.authentication.SetupProbeFlow;
import us.illimite.keycloak.idpsetup.repositories.connections.NativeIdentityProviderRepository;
import us.illimite.keycloak.idpsetup.repositories.connections.TargetUpdateGuardRepository;
import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository;
import us.illimite.keycloak.idpsetup.repositories.probes.ProbeStore;
import us.illimite.keycloak.idpsetup.security.FirstBrokerLoginFlowPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.security.SetupLinkAuthorization;
import us.illimite.keycloak.idpsetup.security.TargetFingerprint;
import us.illimite.keycloak.idpsetup.security.TokenHasher;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService;
import us.illimite.keycloak.idpsetup.services.audit.SetupAuditService.Outcome;
import us.illimite.keycloak.idpsetup.services.connections.ConnectionAccessService;
import us.illimite.keycloak.idpsetup.services.connections.ConnectionCatalogService;
import us.illimite.keycloak.idpsetup.services.probes.ProbeActivationPolicy;
import us.illimite.keycloak.idpsetup.services.probes.ProbeAttemptService;
import us.illimite.keycloak.idpsetup.services.probes.ProbeConfigurationFingerprint;
import us.illimite.keycloak.idpsetup.services.profiles.SetupMappingSelection;
import us.illimite.keycloak.idpsetup.services.profiles.SetupProfileService;
import us.illimite.keycloak.idpsetup.services.protocols.CertificateSetPolicy;
import us.illimite.keycloak.idpsetup.services.protocols.CredentialDelta;
import us.illimite.keycloak.idpsetup.services.protocols.DraftCorrectionPolicy;
import us.illimite.keycloak.idpsetup.services.protocols.MaintenanceDelta;
import us.illimite.keycloak.idpsetup.services.protocols.OidcConfigurationPolicy;
import us.illimite.keycloak.idpsetup.services.protocols.ProtocolConfigurationPolicy;
import us.illimite.keycloak.idpsetup.services.protocols.SamlConfigurationPolicy;
import us.illimite.keycloak.idpsetup.services.registration.SetupTestClient;

/**
 * Owns the full lifecycle of self-service identity provider setup links: creation of opaque links, the
 * session-scoped draft/test/activate/cancel flow, and lazy cleanup of expired drafts.
 * <p>
 * Security model: the opaque invitation opens an idle-limited browser session with CSRF proof.
 * Capabilities are revocable, scoped to one link, and persisted only as hashes. None of the session-scoped responses
 * expose the organization id, the realm IdP list, or the generated provider alias.
 * <p>
 * Runtime probing of returned identifiers (the transient-identifier check) is driven by a First Broker Login
 * authenticator bound to the draft provider; see {@link SetupProbeFlow} and {@link ProbeStore}. This service
 * only sets up that flow on draft creation and tears it down on activation.
 */
public class IdentityProviderSetupService {

    /**
     * Config key written on the draft provider so a setup link can only ever touch its own draft. While present it
     * also marks the provider as a not-yet-activated draft, so any brokered login through it is treated as a
     * configuration probe (never creating a user). It is removed on activation.
     */
    public static final String SETUP_LINK_ID_CONFIG_KEY = IdentityProviderSetupLink.SETUP_LINK_ID_CONFIG_KEY;
    private static final String SETUP_SELECTED_DOMAIN_CONFIG_KEY = "kc.setup.selected.domain";

    /** Provider types the setup flow supports. */
    public static final Set<String> SUPPORTED_PROVIDER_TYPES = Set.of(
            SAMLIdentityProviderFactory.PROVIDER_ID, OIDCIdentityProviderFactory.PROVIDER_ID);

    /**
     * Organization routing/presentation config keys that belong to the <em>live</em> provider, not to the
     * protocol. A security-update draft is never organization-linked, so these are stripped when cloning the
     * target into a draft and re-applied (from the live provider) on activation - the update never changes scope.
     */
    private static final Set<String> ORG_ROUTING_CONFIG_KEYS = Set.of(
            "kc.org.domain",
            "kc.org.broker.redirect.mode.email-matches",
            OrganizationModel.HIDE_IDP_ON_LOGIN_WHEN_ORGANIZATION_UNKNOWN);

    private final KeycloakSession session;
    private final RealmModel realm;
    private final DeploymentPolicy deploymentPolicy;
    private final SetupMapperService mappers;
    private final ConnectionAccessService connections;
    private final SetupUrls urls;

    public IdentityProviderSetupService(KeycloakSession session) {
        this(session, DeploymentPolicy.fromEnvironment());
    }

    IdentityProviderSetupService(KeycloakSession session, DeploymentPolicy deploymentPolicy) {
        this.session = session;
        this.realm = session.getContext().getRealm();
        this.deploymentPolicy = Objects.requireNonNull(deploymentPolicy, "deploymentPolicy");
        this.mappers = new SetupMapperService(session);
        this.connections = new ConnectionAccessService(session, deploymentPolicy);
        this.urls = new SetupUrls(session, realm);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Admin operations
    // ---------------------------------------------------------------------------------------------------------

    public IdentityProviderSetupLinkRepresentation createSetupLink(
            CreateIdentityProviderSetupLinkRequest request, SetupLinkActor actor) {
        if (request == null) throw error(Status.BAD_REQUEST, "Setup-link request is required");
        try { request.validateNoUnknownFields(); }
        catch (IllegalArgumentException e) { throw error(Status.BAD_REQUEST, "Unknown setup-link request field"); }
        SetupLinkPurpose purpose;
        try { purpose = SetupLinkPurpose.fromString(request.getPurpose()); }
        catch (IllegalArgumentException e) { throw error(Status.BAD_REQUEST, "Unknown setup-link purpose"); }

        SetupLinkProvisioningService.requireProvisioningPurpose(purpose, request.getProvisioning());
        IdentityProviderSetupLink link = new IdentityProviderSetupLink();
        link.setPurpose(purpose);
        link.setRequireTwoSuccessfulTests(request.isRequireTwoSuccessfulTests());

        // The purposes differ in what scope the link carries; everything below (token, lifetime,
        // persistence, representation) is identical.
        OrganizationModel organization = (purpose != SetupLinkPurpose.CREATE)
                ? configureSecurityUpdateLink(request, link, actor)
                : configureCreateLink(request, link, actor);
        int ttl = new InvitationPolicyService(session, realm).apply(link, request, actor,
                organization == null ? null : organization.getName());
        if (purpose == SetupLinkPurpose.CREATE) FirstBrokerLoginFlowPolicy.requireSafe(realm);
        if (request.getProvisioning() != null) {
            new SetupLinkProvisioningService(session).attachOffer(link, request.getProvisioning(), actor);
        }
        int now = Time.currentTime();

        // Drop base64 padding so the opaque ticket can be delivered in the setup URL fragment.
        String token = SecretGenerator.getInstance().generateBase64SecureId(32).replace("=", "");

        link.setRealmId(realm.getId());
        link.setTokenHash(TokenHasher.capability(token));
        link.setCreatedByUserId(actor.userId());
        link.setCreatedAt(now);
        link.setExpiresAt(now + ttl);
        link.setStatus(IdentityProviderSetupStatus.ACTIVE);

        link = store().create(link);
        audit(SetupAuditEventType.LINK_ISSUED, link, actor.userId());

        IdentityProviderSetupLinkRepresentation rep = toAdminRepresentation(link, organization);
        // The raw token and full URL are returned exactly once - they are not recoverable afterwards.
        rep.setTicket(token);
        rep.setSetupUrl(urls.invitation(token));
        return rep;
    }

    /**
     * Configures a {@link SetupLinkPurpose#CREATE} link: allowed provider types, optional organization scope, and
     * native organization associations. Rejects update-only inputs.
     *
     * @return the scoped organization, or {@code null} for an unscoped link.
     */
    private OrganizationModel configureCreateLink(
            CreateIdentityProviderSetupLinkRequest request,
            IdentityProviderSetupLink link,
            SetupLinkActor actor) {
        if (request.getTargetIdentityProviderId() != null && !request.getTargetIdentityProviderId().isBlank()) {
            throw error(Status.BAD_REQUEST, "A target identity provider can only be set for a security-update link");
        }

        List<String> allowedProviderTypes = normalizeProviderTypes(request.getAllowedProviderTypes());

        Set<String> organizationIds;
        try { organizationIds = us.illimite.keycloak.idpsetup.security.OrganizationScopes.requested(
                request.getOrganizationId(), request.getOrganizationIds()); }
        catch (IllegalArgumentException e) { throw error(Status.BAD_REQUEST, e.getMessage()); }
        List<OrganizationModel> organizations = connections.requireOrganizations(organizationIds);
        if (organizations.isEmpty()) requireRealmWideCreation(actor);
        else organizations.forEach(actor::requireManage);
        OrganizationModel organization = organizations.size() == 1 ? organizations.get(0) : null;
        link.setOrganizationIds(organizationIds);
        link.setAllowedProviderTypes(allowedProviderTypes);
        link.setAllowedDomains(List.of());
        return organization;
    }

    /** Pins an update link to an activated connection and its existing organizations. */
    private OrganizationModel configureSecurityUpdateLink(
            CreateIdentityProviderSetupLinkRequest request,
            IdentityProviderSetupLink link,
            SetupLinkActor actor) {
        String targetId = request.getTargetIdentityProviderId();
        if (targetId == null || targetId.isBlank()) {
            throw error(Status.BAD_REQUEST, "A target identity provider ID is required for a security-update link");
        }
        if (request.getOrganizationId() != null || request.getOrganizationIds() != null) {
            throw error(Status.BAD_REQUEST, "A security-update link cannot change organization scope");
        }

        IdentityProviderModel target = targetProviders().getById(targetId);
        if (target == null) {
            throw error(Status.BAD_REQUEST, "Identity provider not found in realm");
        }
        if (link.getPurpose() != SetupLinkPurpose.PROVISION && "oidc".equals(target.getProviderId())) {
            try { OidcConfigurationPolicy.authMethod(target.getConfig().get("clientAuthMethod")); }
            catch (IllegalArgumentException retired) { throw error(Status.BAD_REQUEST, "Existing OIDC authentication is unsupported; ask the realm owner to configure a secret-based method"); }
        }
        if (!SUPPORTED_PROVIDER_TYPES.contains(target.getProviderId())) {
            throw error(Status.BAD_REQUEST, "This identity provider type is not supported for self-service updates");
        }
        if (isDraft(target)) {
            // A not-yet-activated draft is itself owned by another setup link; never let one link target another's draft.
            throw error(Status.BAD_REQUEST, "Identity provider has not been activated yet and cannot be updated");
        }

        // Lock before pinning the native baseline or the independent extension revision.
        link.setTargetProviderInternalId(targetId);
        lockTarget(link);
        target = targetProviders().getById(targetId);
        if (target == null || isDraft(target) || !SUPPORTED_PROVIDER_TYPES.contains(target.getProviderId()))
            throw error(Status.CONFLICT, "Target connection changed during issuance");
        Set<String> targetOrganizationIds = ConnectionAccessService.organizationIds(target);
        List<OrganizationModel> organizations = connections.requireOrganizations(targetOrganizationIds);
        if (organizations.isEmpty()) requireRealmWideCreation(actor);
        else organizations.forEach(actor::requireManage);
        // An update link lets its holder replace this connection's trust material, so it needs the same native
        // authority as editing the identity provider unless the connection was established by a setup link.
        ConnectionAccessService.requireUpdateAuthority(target, actor);
        if (link.getPurpose() == SetupLinkPurpose.ROTATE_CREDENTIALS && "saml".equals(target.getProviderId()))
            SamlConfigurationPolicy.requireStaticCertificateVerification(target);
        OrganizationModel organization = organizations.size() == 1 ? organizations.get(0) : null;
        String targetOrganizationId = organization == null ? null : organization.getId();

        if ((link.getPurpose() == SetupLinkPurpose.MAINTAIN || link.getPurpose() == SetupLinkPurpose.PROVISION)
                && (!target.isEnabled() || organization != null && !organization.isEnabled()))
            throw error(Status.BAD_REQUEST, "Maintenance requires an enabled connection and, when associated, an enabled organization");
        link.setTargetProviderInternalId(target.getInternalId());
        link.setTargetProviderAliasSnapshot(target.getAlias());
        link.setTargetProviderFingerprint(link.getPurpose() == SetupLinkPurpose.PROVISION
                ? SetupLinkProvisioningService.targetFingerprint(session, target) : targetFingerprint(target));
        link.setTargetUpdateRevision(new TargetUpdateGuardRepository(session).snapshot(realm.getId(), targetId));
        link.setTargetProviderOrganizationId(targetOrganizationId);
        // Updates keep the existing connection's protocol and organization scope.
        link.setAllowedProviderTypes(List.of(target.getProviderId()));
        link.setOrganizationIds(targetOrganizationIds);
        link.setAllowedDomains(new ArrayList<>());
        return organization;
    }

    public PagedSetupLinks listSetupLinks(SetupLinkActor actor, Integer first, Integer max) {
        return listSetupLinks(actor, first, max, null);
    }

    public PagedSetupLinks listSetupLinks(SetupLinkActor actor, Integer first, Integer max, String status) {
        return listSetupLinks(actor, first, max, status, null, false, null);
    }

    public PagedSetupLinks listSetupLinks(SetupLinkActor actor, Integer first, Integer max, String status,
            String organizationId, Boolean realmOnly, String connectionId) {
        return listSetupLinks(actor, first, max, status, organizationId, realmOnly, connectionId, false);
    }

    public PagedSetupLinks listSetupLinks(SetupLinkActor actor, Integer first, Integer max, String status,
            String organizationId, Boolean realmOnly, String connectionId, Boolean activeOnly) {
        PageRequest page = requirePage(first, max);
        requireHistoryId(organizationId, "organizationId", 255);
        requireHistoryId(connectionId, "connectionId", 36);
        boolean onlyRealmLinks = Boolean.TRUE.equals(realmOnly);
        if (organizationId != null && onlyRealmLinks) {
            throw error(Status.BAD_REQUEST, "organizationId and realmOnly cannot be combined");
        }
        IdentityProviderSetupStatus statusFilter;
        try {
            statusFilter = status == null || status.isBlank() ? null : IdentityProviderSetupStatus.valueOf(status);
        } catch (IllegalArgumentException invalidStatus) {
            throw error(Status.BAD_REQUEST, "Unknown setup-link status");
        }
        Set<String> organizationIds = actor.platformAdmin() ? null : manageableOrganizationIds(actor);
        boolean onlyActiveLinks = Boolean.TRUE.equals(activeOnly);
        int now = Time.currentTime();
        SetupLinkRepository repository = store();
        List<IdentityProviderSetupLinkRepresentation> items = repository
                .getByRealm(realm.getId(), organizationIds, page.first(), page.max(), statusFilter,
                        organizationId, onlyRealmLinks, connectionId, onlyActiveLinks, now).stream()
                .map(link -> toAdminRepresentation(link, connections.findOrganization(link.getOrganizationId())))
                .toList();
        return new PagedSetupLinks(
                items,
                repository.countByRealm(realm.getId(), organizationIds, statusFilter,
                        organizationId, onlyRealmLinks, connectionId, onlyActiveLinks, now),
                page.first(),
                page.max());
    }

    private static void requireHistoryId(String value, String parameter, int maxLength) {
        if (value != null && (value.isBlank() || value.length() > maxLength
                || value.chars().anyMatch(character -> Character.isWhitespace(character) || Character.isISOControl(character)))) {
            throw error(Status.BAD_REQUEST, parameter + " must be a nonempty ID of at most " + maxLength
                    + " characters without whitespace or control characters");
        }
    }

    public List<OrganizationSummary> listOrganizations(
            SetupLinkActor actor, Integer first, Integer max) {
        return listOrganizations(actor, null, first, max);
    }

    public List<OrganizationSummary> listOrganizations(
            SetupLinkActor actor, String search, Integer first, Integer max) {
        return listOrganizations(actor, search, first, max, null);
    }

    public List<OrganizationSummary> listOrganizations(
            SetupLinkActor actor, String search, Integer first, Integer max, String after) {
        PageRequest page = requirePage(first, max);
        String searchFilter = requireBrowseSearch(search);
        OrganizationProvider provider = organizationProvider();
        if (provider == null || !us.illimite.keycloak.idpsetup.security.OrganizationSupport.available(session)) {
            return List.of();
        }
        if (page.max() == 0) return List.of();
        requireHistoryId(after, "after", 255);
        OrganizationModel anchor = after == null ? null : connections.requireOrganization(after);
        if (anchor != null) actor.requireManage(anchor);
        String afterName = anchor == null ? null : anchor.getName();
        String afterId = after;
        var repository = new us.illimite.keycloak.idpsetup.repositories.workspace.WorkspaceRepository(session);
        // Native FGAP evaluates each organization. Seek through sorted, search-filtered database pages,
        // stopping as soon as the requested number of authorized results has been found.
        int skip = actor.platformAdmin() ? 0 : page.first();
        int batch = actor.platformAdmin() ? page.max() : Math.max(32, page.max());
        var results = new java.util.ArrayList<OrganizationSummary>();
        do {
            var rows = repository.organizationChoices(realm.getId(), searchFilter, actor.platformAdmin() ? page.first() : 0,
                    batch, afterName, afterId, actor.platformAdmin() ? null : session);
            for (var row : rows) {
                OrganizationModel org = provider.getById(row.id());
                if (org == null || !actor.canManage(org)) continue;
                if (skip > 0) { skip--; continue; }
                results.add(toOrganizationSummary(org));
                if (results.size() == page.max()) return results;
            }
            if (actor.platformAdmin() || rows.size() < batch) break;
            var last = rows.get(rows.size() - 1);
            afterName = last.name();
            afterId = last.id();
        } while (true);
        return results;
    }

    /** Browsing includes shared connections; update invitations retain their independent eligibility checks. */
    public PagedConnections listConnections(SetupLinkActor actor, String organizationId, Boolean realmOnly,
            String search, Integer first, Integer max) {
        PageRequest page = requirePage(first, max);
        requireHistoryId(organizationId, "organizationId", 255);
        String searchFilter = requireBrowseSearch(search);
        boolean onlyRealmConnections = Boolean.TRUE.equals(realmOnly);
        if (organizationId != null && onlyRealmConnections) {
            throw error(Status.BAD_REQUEST, "organizationId and realmOnly cannot be combined");
        }
        if (onlyRealmConnections) actor.requirePlatformAdmin();
        if (organizationId != null) actor.requireManage(connections.requireOrganization(organizationId));

        var filter = new ConnectionCatalogFilter(realm.getId(), organizationId, onlyRealmConnections, searchFilter);
        return new ConnectionCatalogService(session, connections).list(filter, page, actor);
    }

    /** Additive only: authorize the complete existing and requested scope before touching native associations. */
    public IdentityProviderConnectionSummary addConnectionOrganizations(String providerId, List<String> requested,
            SetupLinkActor actor) {
        Set<String> additions;
        try { additions = us.illimite.keycloak.idpsetup.security.OrganizationScopes.validate(requested); }
        catch (IllegalArgumentException e) { throw error(Status.BAD_REQUEST, e.getMessage()); }
        lockTarget(providerId);
        IdentityProviderModel provider = targetProviders().getById(providerId);
        if (provider == null || isDraft(provider) || !provider.isEnabled())
            throw error(Status.BAD_REQUEST, "An enabled, activated connection is required");
        Set<String> current = ConnectionAccessService.organizationIds(provider);
        if (current.isEmpty()) actor.requirePlatformAdmin();
        Set<String> combined = new java.util.TreeSet<>(current);
        combined.addAll(additions);
        if (combined.size() > us.illimite.keycloak.idpsetup.security.OrganizationScopes.MAX_ORGANIZATIONS)
            throw error(Status.BAD_REQUEST, "A connection supports at most 50 organizations");
        List<OrganizationModel> organizations = connections.requireOrganizations(combined);
        organizations.forEach(actor::requireManage);
        // Native association changes require manage-identity-providers; delegated issuers may only extend
        // connections that a setup link established.
        ConnectionAccessService.requireUpdateAuthority(provider, actor);
        requireShareable(us.illimite.keycloak.scim.config.ProvisioningFeature.available(session)
                && new us.illimite.keycloak.scim.services.ConnectionProvisioning(session).lockActiveForProvider(providerId));
        addNativeAssociations(provider, organizations.stream().filter(org -> !current.contains(org.getId())).toList());
        IdentityProviderModel updated = targetProviders().getById(providerId);
        return connections.summary(updated, actor, null);
    }

    private void addNativeAssociations(IdentityProviderModel provider, List<OrganizationModel> organizations) {
        try {
            for (OrganizationModel organization : organizations) {
                // Native Keycloak defaults: autoMembership=true, UNMANAGED. Never update existing link settings.
                if (!organizationProvider().addIdentityProvider(organization, provider))
                    throw error(Status.CONFLICT, "Native organization association could not be added");
            }
        } catch (ModelValidationException e) {
            session.getTransactionManager().setRollbackOnly();
            throw error(Status.BAD_REQUEST, "Native organization association is invalid");
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    /** A connection with provisioning stays bound to one organization until provisioning is disabled. */
    static void requireShareable(boolean provisioned) {
        if (provisioned) throw new IdentityProviderSetupException("provisioning_blocks_sharing",
                "Disable provisioning before adding organizations to this connection", Status.CONFLICT);
    }

    static void requireProvisioningOwner(SetupLinkActor actor) {
        if (!actor.platformAdmin() || !actor.userManager())
            throw new IdentityProviderSetupException("provisioning_access_denied",
                    "Managing provisioning requires realm, identity-provider and user management", Status.FORBIDDEN);
    }

    /** Disables the provisioning connection(s) pinned to this provider using the add-on's safe disable. */
    public java.util.Optional<us.illimite.keycloak.scim.services.ConnectionProvisioning.DisableProgress> disableConnectionProvisioning(
            String providerId, String expectedConnectionId, SetupLinkActor actor,
            org.keycloak.services.resources.admin.AdminEventBuilder adminEvent) {
        requireProvisioningOwner(actor);
        if (!us.illimite.keycloak.scim.config.ProvisioningFeature.available(session))
            throw new IdentityProviderSetupException("provisioning_unavailable",
                    "Provisioning is not enabled on this server", Status.NOT_FOUND);
        if (providerId == null || !new NativeIdentityProviderRepository(session).lockTarget(realm.getId(), providerId))
            throw error(Status.NOT_FOUND, "Connection not found");
        IdentityProviderModel provider = targetProviders().getById(providerId);
        if (provider == null) throw error(Status.NOT_FOUND, "Connection not found");
        if (!connections.canManage(provider, actor)) throw new SetupLinkActor.AccessDeniedException("Connection access denied");
        try {
            return new us.illimite.keycloak.scim.services.ConnectionProvisioning(session).disableForProvider(providerId, expectedConnectionId, adminEvent);
        } catch (us.illimite.keycloak.scim.errors.ProvisioningException
                | us.illimite.keycloak.scim.errors.ManagementException unsafe) {
            throw new IdentityProviderSetupException("provisioning_disable_conflict",
                    "Provisioning could not be safely disabled. Review the connection's access and retry.", Status.CONFLICT);
        }
    }

    private static String requireBrowseSearch(String search) {
        if (search == null) return null;
        if (search.length() > 255 || search.chars().anyMatch(Character::isISOControl)) {
            throw error(Status.BAD_REQUEST, "Search must be at most 255 characters without control characters");
        }
        String normalized = search.strip().toLowerCase(Locale.ROOT);
        return normalized.isEmpty() ? null : normalized;
    }

    public List<IdentityProviderTargetSummary> listTargets(
            SetupLinkActor actor, String organizationId, Integer first, Integer max) {
        return listTargets(actor, organizationId, null, first, max, null);
    }

    public List<IdentityProviderTargetSummary> listTargets(SetupLinkActor actor, String organizationId,
            String search, Integer first, Integer max, String after) {
        PageRequest page = requirePage(first, max);
        String filter = requireBrowseSearch(search);
        String scope = authorizeTargetScope(actor, organizationId);
        if (page.max() == 0) return List.of();
        var repository = new us.illimite.keycloak.idpsetup.repositories.workspace.WorkspaceRepository(session);
        String afterAlias = null;
        if (after != null) {
            requireHistoryId(after, "after", 255);
            var anchor = resolveTarget(after);
            if (!eligibleTarget(anchor, scope, actor)) throw error(Status.NOT_FOUND, "Target connection unavailable");
            afterAlias = anchor.getAlias();
        }
        int candidateOffset = actor.platformAdmin() ? page.first() : 0;
        int skip = actor.platformAdmin() ? 0 : page.first();
        var results = new java.util.ArrayList<IdentityProviderTargetSummary>();
        do {
            var ids = repository.targetChoices(realm.getId(), scope, actor.identityProviderManager(), filter, candidateOffset, page.max(), afterAlias, after);
            for (String id : ids) {
                var provider = identityProviders().getById(id);
                if (!eligibleTarget(provider, scope, actor)) continue;
                if (skip > 0) { skip--; continue; }
                results.add(toTargetSummary(provider));
                if (results.size() == page.max()) return results;
            }
            candidateOffset += ids.size();
            if (ids.size() < page.max()) return results;
        } while (true);
    }

    public IdentityProviderTargetSummary target(SetupLinkActor actor, String organizationId, String id) {
        String scope = authorizeTargetScope(actor, organizationId);
        requireHistoryId(id, "target", 255);
        var provider = resolveTarget(id);
        if (!eligibleTarget(provider, scope, actor)) throw error(Status.NOT_FOUND, "Target connection unavailable");
        return toTargetSummary(provider);
    }

    private IdentityProviderModel resolveTarget(String id) {
        try { return identityProviders().getById(id); }
        catch (org.keycloak.models.ModelException wrongRealm) { return null; }
    }

    private String authorizeTargetScope(SetupLinkActor actor, String organizationId) {
        if (organizationId == null || organizationId.isBlank()) {
            actor.requirePlatformAdmin();
            return null;
        }
        actor.requireManage(connections.requireOrganization(organizationId));
        return organizationId;
    }

    private boolean eligibleTarget(IdentityProviderModel provider, String scope, SetupLinkActor actor) {
        if (provider == null || !SUPPORTED_PROVIDER_TYPES.contains(provider.getProviderId()) || isDraft(provider)) return false;
        Set<String> ids = ConnectionAccessService.organizationIds(provider);
        return (scope == null ? ids.isEmpty() : ids.contains(scope))
                && connections.canManage(provider, actor) && ConnectionAccessService.canUpdate(provider, actor);
    }

    public void revokeSetupLink(String id, SetupLinkActor actor) {
        IdentityProviderSetupLink link = store().lockById(id);
        if (link == null || !realm.getId().equals(link.getRealmId())) {
            throw error(Status.NOT_FOUND, "Setup link not found");
        }
        requireActorScope(link, actor);
        if (link.getStatus().isTerminal()) {
            int now = Time.currentTime();
            if (link.getPurpose() == SetupLinkPurpose.CREATE && link.getStatus() == IdentityProviderSetupStatus.ACTIVATED
                    && link.isProvisioningOffered() && link.getProvisioningWithdrawnAt() == null
                    && link.getProvisioningConnectionId() == null && link.getExpiresAt() > now) {
                link.setProvisioningWithdrawnAt(now);
                store().update(link);
                audit(SetupAuditEventType.PROVISIONING_WITHDRAWN, link, actor.userId());
            }
            return;
        }
        removePendingProvider(link);
        clearProbe(link);
        link.setStatus(IdentityProviderSetupStatus.REVOKED);
        link.setRevokedAt(Time.currentTime());
        store().update(link);
        audit(SetupAuditEventType.LINK_REVOKED, link, actor.userId());
    }

    private void requireActorScope(IdentityProviderSetupLink link, SetupLinkActor actor) {
        if (!link.isOrganizationScoped()) {
            actor.requirePlatformAdmin();
            return;
        }
        for (String id : link.getOrganizationIds()) actor.requireManage(connections.findOrganization(id));
    }

    private void requireRealmWideCreation(SetupLinkActor actor) {
        if (!SetupLinkAuthorization.permitsRealmWide(deploymentPolicy, actor)) {
            throw new SetupLinkActor.AccessDeniedException(
                    "Realm-wide setup links are disabled or unauthorized");
        }
    }

    private Set<String> manageableOrganizationIds(SetupLinkActor actor) {
        OrganizationProvider provider = organizationProvider();
        if (provider == null) {
            return Set.of();
        }
        return provider.getAllStream()
                .filter(actor::canManage)
                .map(OrganizationModel::getId)
                .collect(Collectors.toUnmodifiableSet());
    }

    // ---------------------------------------------------------------------------------------------------------
    // Setup-session operations
    // ---------------------------------------------------------------------------------------------------------

    /** Pure registration read: no draft creation, expiry cleanup, or probe-attempt issuance. */
    public us.illimite.keycloak.idpsetup.models.api.SetupRegistration getRegistrationForLink(String linkId, String providerType) {
        IdentityProviderSetupLink link = requireConfigurationLink(linkId, providerType);
        IdentityProviderModel target = link.isSecurityUpdate() ? requireTargetProvider(link) : null;
        IdentityProviderModel draft = link.getPendingIdentityProviderAlias() == null ? null : requirePendingProvider(link);
        String alias = draft == null ? plannedAlias(link, providerType) : draft.getAlias();
        if (draft != null && !providerType.equals(draft.getProviderId()))
            throw error(Status.CONFLICT, "Provider type cannot change after a draft is created");
        if (draft == null) requireAvailablePlannedAlias(alias);
        String callback = urls.brokerCallback(alias);
        String entityId = null;
        if ("saml".equals(providerType)) {
            Map<String, String> config = draft != null ? draft.getConfig() : target == null ? Map.of() : target.getConfig();
            entityId = config.get("entityId");
            if (entityId == null || entityId.isBlank()) {
                entityId = urls.realmEntityId();
            }
        }
        return new us.illimite.keycloak.idpsetup.models.api.SetupRegistration(providerType, callback, entityId,
                link.isSecurityUpdate(), draft != null && "saml".equals(providerType) && callback != null ? callback + "/descriptor" : null);
    }

    public us.illimite.keycloak.idpsetup.models.api.MetadataImportResponse importMetadataForLink(String linkId,
            us.illimite.keycloak.idpsetup.models.api.MetadataImportRequest request) {
        if (request == null) throw error(Status.BAD_REQUEST, "A metadata URL is required");
        IdentityProviderSetupLink link = requireConfigurationLink(linkId, request.providerType());
        if (link.isSecurityUpdate()) requireTargetProvider(link);
        if (link.getPendingIdentityProviderAlias() != null
                && !request.providerType().equals(requirePendingProvider(link).getProviderId()))
            throw error(Status.CONFLICT, "Provider type cannot change after a draft is created");
        var network = new us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy(deploymentPolicy, java.net.InetAddress::getAllByName);
        // Each invitation uses its own share of the outbound budget, so one recipient cannot stall every import.
        String document = new us.illimite.keycloak.idpsetup.clients.http.MetadataTransport(session, network)
                .fetch(request.url(), "oidc".equals(request.providerType()) ? 64 * 1024 : 128 * 1024,
                        "metadata:" + realm.getId() + ":" + link.getId());
        if ("oidc".equals(request.providerType())) {
            var parsed = us.illimite.keycloak.idpsetup.services.protocols.SecureMetadataParser.parseOidcDiscovery(document);
            network.validateHttpsEndpoint(parsed.issuer()); network.validateHttpsEndpoint(parsed.authorizationUrl());
            network.validateHttpsEndpoint(parsed.tokenUrl()); network.validateHttpsEndpoint(parsed.jwksUrl());
            if (parsed.userInfoUrl() != null) network.validateHttpsEndpoint(parsed.userInfoUrl());
        } else {
            var parsed = us.illimite.keycloak.idpsetup.services.protocols.SecureMetadataParser.parseSaml(document);
            network.validateHttpsEndpoint(parsed.singleSignOnServiceUrl());
            if (parsed.singleLogoutServiceUrl() != null) network.validateHttpsEndpoint(parsed.singleLogoutServiceUrl());
        }
        return new us.illimite.keycloak.idpsetup.models.api.MetadataImportResponse(document);
    }

    private IdentityProviderSetupLink requireConfigurationLink(String linkId, String providerType) {
        IdentityProviderSetupLink link = loadById(linkId);
        requireSingleSignOnLink(link);
        if (link.getExpiresAt() < Time.currentTime()) throw error(Status.GONE, "Setup link has expired");
        requireStatus(link, IdentityProviderSetupStatus.ACTIVE, IdentityProviderSetupStatus.DRAFT_CREATED,
                IdentityProviderSetupStatus.TEST_STARTED, IdentityProviderSetupStatus.TEST_SUCCEEDED);
        if (providerType == null || !SUPPORTED_PROVIDER_TYPES.contains(providerType)
                || !link.getAllowedProviderTypes().contains(providerType)
                || !frozenPolicy(link).allowedProtocols().contains(SetupPolicy.Protocol.valueOf(providerType)))
            throw error(Status.BAD_REQUEST, "Provider type not allowed for this setup link");
        connections.requireOrganizations(link.getOrganizationIds());
        if (link.isSecurityUpdate() && !providerType.equals(requireTargetProvider(link).getProviderId()))
            throw error(Status.BAD_REQUEST, "Provider type must match the existing identity provider");
        return link;
    }

    private String plannedAlias(IdentityProviderSetupLink link, String providerType) {
        // Versioned derivation stays stable across sessions and upgrades; never derives from a bearer secret.
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(
                    ("idp-setup-alias-v1\n" + realm.getId() + "\n" + link.getId() + "\n" + providerType)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return "setup-" + providerType + "-" + java.util.HexFormat.of().formatHex(digest, 0, 16);
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    private void requireAvailablePlannedAlias(String alias) {
        if (identityProviders().getByAlias(alias) != null)
            throw error(Status.CONFLICT, "The registered callback is unavailable; request a new setup link");
    }

    public IdentityProviderSetupContextRepresentation getContextForLink(String linkId) {
        IdentityProviderSetupLink link = loadById(linkId);
        // A validated browser session may show its completion screen; mutation paths still reject completion.
        return getContext(link.getStatus() == IdentityProviderSetupStatus.ACTIVATED ? link : applyLazyExpiry(link));
    }

    private IdentityProviderSetupContextRepresentation getContext(IdentityProviderSetupLink link) {

        IdentityProviderSetupContextRepresentation context = new IdentityProviderSetupContextRepresentation();
        context.setPurpose(link.getPurpose());
        context.setRequireTwoSuccessfulTests(link.isRequireTwoSuccessfulTests());
        boolean featureEnabled = us.illimite.keycloak.scim.config.ProvisioningFeature.available(session);
        boolean provisioningOffered = SetupLinkProvisioningService.provisioningOffered(link, featureEnabled);
        context.setProvisioningOffered(provisioningOffered);
        context.setProvisioningWithdrawn(link.getProvisioningWithdrawnAt() != null);
        context.setProvisioningEnabled(featureEnabled && link.getProvisioningConnectionId() != null);
        context.setProvisioningScopes(provisioningOffered ? SetupLinkProvisioningService.scopeList(link) : java.util.List.of());
        context.setConnectionDisplayName(link.getConnectionDisplayName());
        context.setShowOnLoginPage(link.isShowOnLogin());
        context.setOrganizationScoped(link.isOrganizationScoped());
        context.setShared(link.isShared());
        context.setAllowedProviderTypes(link.getAllowedProviderTypes());
        context.setCanChooseOrganization(false);
        context.setCanChooseExistingIdentityProvider(false);
        context.setCanEditAlias(false);
        context.setStatus(link.getStatus());
        SetupPolicy policy = frozenPolicy(link);
        context.setBranding(policy.branding());
        context.setMappingRules(link.isSecurityUpdate() ? policy.mappings() : policy.allMappings());
        context.setDefaultMappingTargets(policy.mappings().stream().map(SetupPolicy.MappingRule::target).toList());
        context.setMaintenanceCapabilities(maintenanceCapabilities(link, policy));
        context.setAllowDraftCorrections(policy.allowDraftCorrections());
        context.setAllowedOidcAuthMethods(policy.allowedOidcAuthMethods());
        context.setCompletion(policy.completion().supportUrl() == null && policy.completion().returnUrl() == null
                ? policy.completion() : new SetupProfileService(session, realm).safeCompletion(policy));

        if (link.isOrganizationScoped()) {
            List<OrganizationModel> organizations = connections.requireOrganizations(link.getOrganizationIds());
            context.setOrganizationDisplayName(organizations.stream().map(OrganizationModel::getName)
                    .collect(Collectors.joining(", ")));
        }

        IdentityProviderModel draft = resolvePendingProvider(link);
        if (draft != null) {
            requireUpdateDraftSettings(link, draft);
            context.setDraftCreated(true);
            context.setDraftProviderType(draft.getProviderId());
            ProbeScope scope = currentProbeScope(link, draft);
            if (scope != null) {
                context.setStartTestUrl(urls.startTest());
                if (link.getStatus().acceptsProbe()) {
                    IdentityProviderSetupProbeResult probe = new ProbeStore(session).read(scope);
                    context.setRequiredClaimsPassed(probe.getRequiredClaimsPassed());
                    context.setRequiredClaimDiagnostics(probe.getRequiredClaimDiagnostics());
                    context.setTestUrl(urls.probeLogin(draft.getAlias(), new ProbeAttemptService(session).issue(scope, 1)));
                    context.setTestReauthUrl(urls.probeLogin(draft.getAlias(), new ProbeAttemptService(session).issue(scope, 2)));
                }
            }
            context.setRedirectUri(urls.brokerCallback(draft.getAlias()));
        }
        return context;
    }

    public IdentityProviderSetupDraftResponse createDraftForLink(
            String linkId, IdentityProviderSetupDraftRequest request) {
        return createDraft(requireActiveById(linkId), request);
    }

    private IdentityProviderSetupDraftResponse createDraft(
            IdentityProviderSetupLink link, IdentityProviderSetupDraftRequest request) {
        requireSingleSignOnLink(link);
        if (request != null) requireIssuerDisplayName(link, request.getDisplayName());

        if (request == null) {
            throw error(Status.BAD_REQUEST, "A protocol configuration is required");
        }
        // Drafts are only safe while this extension's guarded broker factories are the active ones.
        us.illimite.keycloak.idpsetup.providers.broker.BrokerFactoryGuard.requireActive(session.getKeycloakSessionFactory());
        request.validateNoUnknownFields();
        connections.requireOrganizations(link.getOrganizationIds());
        SetupPolicy policy = frozenPolicy(link);
        if (link.getProfileId() != null || !policy.additionalMappings().isEmpty()) {
            try { new SetupProfileService(session, realm).validateSnapshot(policy, link.getProfileId() != null); }
            catch (IllegalArgumentException e) { throw error(Status.CONFLICT, "Setup profile mapping authority changed"); }
        }

        String providerType = request.getProviderType();
        if (providerType == null || !link.getAllowedProviderTypes().contains(providerType)) {
            throw error(Status.BAD_REQUEST, "Provider type not allowed for this setup link");
        }
        if (!policy.allowedProtocols().contains(SetupPolicy.Protocol.valueOf(providerType)))
            throw error(Status.BAD_REQUEST, "Provider type not allowed for this setup profile");
        if (!link.isSecurityUpdate()) {
            try {
                SetupMappingSelection.validate(policy, SetupPolicy.Protocol.valueOf(providerType), request.getMappers(),
                        policy.allMappings().stream().map(SetupPolicy.MappingRule::target).collect(Collectors.toSet()),
                        link.getProfileId() != null);
            } catch (IllegalArgumentException e) {
                throw error(Status.BAD_REQUEST, "Mapping selection is outside the setup profile");
            }
        }

        // For a security-update link the draft is a hidden clone of the target provider: its current protocol
        // config is the base, and the setup user's input (new certificate, secret, endpoints, metadata) is
        // overlaid on top. Organization routing is never cloned - the draft is a pure probe target.
        Map<String, String> baseConfig = null;
        MaintenanceDelta maintenanceDelta = null;
        if (request.getMaintenance() != null && link.getPurpose() != SetupLinkPurpose.MAINTAIN)
            throw error(Status.BAD_REQUEST, "Maintenance requires a maintenance link");
        if (!link.isSecurityUpdate() && request.getRotation() != null) {
            throw error(Status.BAD_REQUEST, "Credential rotation is not allowed for a create link");
        }
        if (link.isSecurityUpdate()) {
            if (request.getSaml() != null || request.getOidc() != null) {
                throw error(Status.BAD_REQUEST, "Protocol settings are not allowed for a credential-rotation link");
            }
            if (request.getMappers() != null && !request.getMappers().isEmpty()) {
                throw error(Status.BAD_REQUEST, "Mappers are not allowed for a credential-rotation link");
            }
            IdentityProviderModel target = requireTargetProvider(link);
            if (!providerType.equals(target.getProviderId())) {
                throw error(Status.BAD_REQUEST, "Provider type must match the existing identity provider");
            }
            if (link.getPurpose() == SetupLinkPurpose.MAINTAIN) {
                if (request.getRotation() != null || request.getDisplayName() != null)
                    throw error(Status.BAD_REQUEST, "Use typed maintenance fields");
                maintenanceDelta = MaintenanceDelta.prepare(target, request.getMaintenance(), policy);
                baseConfig = cloneTargetConfigForDraft(target);
                baseConfig.putAll(maintenanceDelta.probeReplacements());
                mappers.validateManagedMappers(target, policy, maintenanceDelta.plan());
            } else {
                baseConfig = CredentialDelta.forTarget(target, request.getRotation())
                        .applyTo(cloneTargetConfigForDraft(target));
            }
        }

        String alias = plannedAlias(link, providerType);
        requireAvailablePlannedAlias(alias);
        IdentityProviderRepresentation representation = toIdentityProviderRepresentation(
                request, alias, link.getId(), baseConfig, link.isSecurityUpdate());
        if (link.getPurpose() == SetupLinkPurpose.CREATE) representation.setDisplayName(link.getConnectionDisplayName());
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN) {
            IdentityProviderModel target = requireTargetProvider(link);
            representation.setDisplayName(maintenanceDelta.plan().displayName()
                    ? request.getMaintenance().getDisplayName() : target.getDisplayName());
        }
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(providerType)) {
            requireOidcAuthentication(policy, representation.getConfig(), Status.BAD_REQUEST);
        }

        // Atomically claim the link (ACTIVE -> DRAFT_CREATED, recording the pending alias) before creating
        // anything. A concurrent createDraft on the same ticket updates zero rows here and is rejected, so two
        // parallel calls can never each create a draft provider (the loser bails before any IdP exists).
        if (!store().tryStartDraft(link.getId(), alias)) {
            throw error(Status.CONFLICT, "A draft identity provider is already being created for this setup link");
        }

        IdentityProviderModel idp;
        try {
            idp = RepresentationToModel.toModel(realm, representation, session);
        } catch (IllegalArgumentException e) {
            throw error(Status.BAD_REQUEST, Optional.ofNullable(e.getMessage()).orElse("Invalid identity provider configuration"));
        }
        idp.setEnabled(true);
        idp.setHideOnLogin(true);
        idp.setOrganizationIds(Set.of());
        idp.getConfig().put(SETUP_LINK_ID_CONFIG_KEY, link.getId());
        idp.setFirstBrokerLoginFlowId(SetupProbeFlow.ensureFlow(session, realm).getId());
        SetupTestClient.ensure(session, realm);
        try { identityProviders().create(idp); }
        catch (org.keycloak.models.ModelDuplicateException collision) {
            throw error(Status.CONFLICT, "The registered callback is unavailable; request a new setup link");
        }
        if (!link.isSecurityUpdate()) {
            mappers.createDefaultMappers(alias, providerType, request.getMappers(), policy, link.getProfileId() != null);
        } else {
            // Credential tests must run the same identity/profile preprocessing as the live connection.
            IdentityProviderModel target = requireTargetProvider(link);
            mappers.cloneMappers(target.getAlias(), alias);
        }

        if (maintenanceDelta != null && !maintenanceDelta.plan().mapperNames().isEmpty())
            mappers.replaceMaintenanceMappers(idp, request.getMaintenance().getMappers(), policy, maintenanceDelta.plan());
        link = loadById(link.getId());
        if (maintenanceDelta != null) link.setMaintenancePlanJson(writeMaintenancePlan(maintenanceDelta.plan()));
        idp = identityProviders().getByAlias(alias);
        link.setDraftRevision(Math.max(1, link.getDraftRevision() + 1));
        link.setProbeGeneration(org.keycloak.models.utils.KeycloakModelUtils.generateId());
        link.setPendingProviderInternalId(idp.getInternalId());
        link.setTestConfigurationDigest(configurationDigest(idp));
        store().update(link);
        IdentityProviderSetupDraftResponse response = new IdentityProviderSetupDraftResponse();
        response.setAliasDisplayName(Optional.ofNullable(link.getConnectionDisplayName()).orElse("Identity provider"));
        response.setStartTestUrl(urls.startTest());
        response.setRedirectUri(urls.brokerCallback(alias));
        response.setStatus(IdentityProviderSetupStatus.DRAFT_CREATED);
        response.setDraftRevision(link.getDraftRevision());
        audit(SetupAuditEventType.DRAFT_CREATED, loadById(link.getId()), null);
        return response;
    }

    /** Redacted view of the exact hidden draft owned by this browser session's link. */
    public IdentityProviderSetupDraftView getDraftById(String linkId) {
        IdentityProviderSetupLink link = applyLazyExpiry(loadById(linkId));
        requireStatus(link, IdentityProviderSetupStatus.DRAFT_CREATED, IdentityProviderSetupStatus.TEST_STARTED,
                IdentityProviderSetupStatus.TEST_SUCCEEDED);
        IdentityProviderModel draft = requirePendingProvider(link);
        if (!Objects.equals(link.getPendingProviderInternalId(), draft.getInternalId()))
            throw error(Status.CONFLICT, "Draft provider identity changed");
        return draftView(link, draft);
    }

    /** Revises an owned hidden provider only when its current revision and proof scope still match. */
    public IdentityProviderSetupDraftView correctDraftById(String linkId,
            IdentityProviderSetupDraftCorrectionRequest correction) {
        if (correction == null) throw error(Status.BAD_REQUEST, "Draft correction is required");
        correction.validate();
        IdentityProviderSetupLink link = applyLazyExpiry(loadById(linkId));
        requireStatus(link, IdentityProviderSetupStatus.DRAFT_CREATED, IdentityProviderSetupStatus.TEST_STARTED,
                IdentityProviderSetupStatus.TEST_SUCCEEDED);
        connections.requireOrganizations(link.getOrganizationIds());
        SetupPolicy policy = frozenPolicy(link);
        if (!policy.allowDraftCorrections()) throw error(Status.CONFLICT, "Draft corrections are disabled by this setup profile");
        if (link.getDraftRevision() != correction.getExpectedDraftRevision())
            throw error(Status.CONFLICT, "Draft revision changed; reload before editing");
        if (link.getProfileId() != null || !policy.additionalMappings().isEmpty()) {
            try { new SetupProfileService(session, realm).validateSnapshot(policy, link.getProfileId() != null); }
            catch (IllegalArgumentException e) { throw error(Status.CONFLICT, "Setup profile mapping authority changed"); }
        }
        IdentityProviderModel draft = requirePendingProvider(link);
        if (!Objects.equals(link.getPendingProviderInternalId(), draft.getInternalId())
                || currentProbeScope(link, draft) == null) {
            throw error(Status.CONFLICT, "Draft provider changed outside this setup link");
        }
        IdentityProviderSetupDraftRequest request = correction.getDraft();
        if (!Objects.equals(draft.getProviderId(), request.getProviderType()))
            throw error(Status.BAD_REQUEST, "Provider type cannot change during draft correction");
        Map<String, String> nextConfig;
        boolean replaceMappers = false;
        MaintenanceDelta maintenanceDelta = null;
        if (request.getMaintenance() != null && link.getPurpose() != SetupLinkPurpose.MAINTAIN)
            throw error(Status.BAD_REQUEST, "Maintenance requires a maintenance link");
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN) {
            IdentityProviderModel target = requireTargetProvider(link);
            if (request.getRotation() != null || request.getDisplayName() != null || request.getMappers() != null
                    || request.getOidc() != null || request.getSaml() != null)
                throw error(Status.BAD_REQUEST, "Use typed maintenance fields");
            var submitted = request.getMaintenance();
            if (submitted == null) throw error(Status.BAD_REQUEST, "Maintenance fields required");
            var effectiveRequest = new MaintenanceRequest(submitted);
            var prior = readMaintenancePlan(link);
            if ("KEEP".equals(correction.getCredentialAction())) {
                if (effectiveRequest.getClientSecret() != null || effectiveRequest.getSigningCertificates() != null || effectiveRequest.getCertificateOperation() != null)
                    throw error(Status.BAD_REQUEST, "KEEP cannot submit credentials");
                if (prior.clientSecret()) effectiveRequest.setClientSecret(draft.getConfig().get("clientSecret"));
                if (prior.certificateOperation() != null) {
                    effectiveRequest.setCertificateOperation(prior.certificateOperation());
                    effectiveRequest.setSigningCertificates(List.of(draft.getConfig().get("signingCertificate").split(",")));
                }
            }
            maintenanceDelta = MaintenanceDelta.correct(target, effectiveRequest, policy, draft, prior);
            mappers.validateManagedMappers(target, policy, maintenanceDelta.plan());
            nextConfig = cloneTargetConfigForDraft(target);
            nextConfig.putAll(maintenanceDelta.probeReplacements());
            nextConfig.put(SETUP_LINK_ID_CONFIG_KEY, link.getId());
            if ("oidc".equals(target.getProviderId())) nextConfig.put("prompt", "login");
        } else if (link.isSecurityUpdate()) {
            IdentityProviderModel target = requireTargetProvider(link);
            if (request.getOidc() != null || request.getSaml() != null
                    || request.getMappers() != null || request.getDisplayName() != null)
                throw error(Status.BAD_REQUEST, "Security update cannot change provider identity or routing");
            if ("KEEP".equals(correction.getCredentialAction())) {
                if (request.getRotation() != null) throw error(Status.BAD_REQUEST, "KEEP cannot submit credentials");
                nextConfig = new HashMap<>(draft.getConfig());
            } else {
                nextConfig = CredentialDelta.forTarget(target, request.getRotation())
                        .applyTo(new HashMap<>(draft.getConfig()));
            }
        } else {
            if (request.getRotation() != null) throw error(Status.BAD_REQUEST, "Rotation is not allowed for a create link");
            if (request.getMappers() != null) {
                try {
                    SetupMappingSelection.validate(policy, SetupPolicy.Protocol.valueOf(draft.getProviderId()),
                            request.getMappers(), policy.allMappings().stream().map(SetupPolicy.MappingRule::target)
                                    .collect(Collectors.toSet()), link.getProfileId() != null);
                } catch (IllegalArgumentException e) {
                    throw error(Status.BAD_REQUEST, "Mapping selection is outside the setup profile");
                }
                replaceMappers = true;
            }
            if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(draft.getProviderId())) {
                if (request.getSaml() != null) throw error(Status.BAD_REQUEST, "SAML settings are not allowed for OIDC");
                nextConfig = new HashMap<>(DraftCorrectionPolicy.oidc(new OidcConfigurationPolicy(),
                        draft.getConfig(), request.getOidc(), correction.getCredentialAction()));
            } else {
                if (request.getOidc() != null) throw error(Status.BAD_REQUEST, "OIDC settings are not allowed for SAML");
                nextConfig = new HashMap<>(DraftCorrectionPolicy.saml(new SamlConfigurationPolicy(),
                        draft.getConfig(), request.getSaml(), correction.getCredentialAction()));
            }
            nextConfig.put(SETUP_LINK_ID_CONFIG_KEY, link.getId());
            if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(draft.getProviderId())) nextConfig.put("prompt", "login");
        }
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(draft.getProviderId()))
            requireOidcAuthentication(policy, nextConfig, Status.BAD_REQUEST);
        String nextGeneration = org.keycloak.models.utils.KeycloakModelUtils.generateId();
        ProbeScope oldScope = currentProbeScope(link, draft);
        if (!store().tryCorrectDraft(link.getId(), link.getDraftRevision(), link.getProbeGeneration(),
                draft.getInternalId(), link.getTestConfigurationDigest(), nextGeneration))
            throw error(Status.CONFLICT, "Draft was edited or activated concurrently");
        try {
            if ("oidc".equals(draft.getProviderId())) nextConfig.put(IdentityProviderSetupLink.NETWORK_GUARD_CONFIG_KEY, "true");
            draft.setConfig(nextConfig);
            if (!link.isSecurityUpdate()) {
                requireIssuerDisplayName(link, request.getDisplayName());
                draft.setDisplayName(link.getConnectionDisplayName());
            }
            if (maintenanceDelta != null) {
                IdentityProviderModel target = requireTargetProvider(link);
                draft.setDisplayName(maintenanceDelta.plan().displayName()
                        ? request.getMaintenance().getDisplayName() : target.getDisplayName());
                // Rebuild from the unchanged live mapper set, then apply the new authorized selections.
                identityProviders().getMappersByAliasStream(draft.getAlias()).toList().forEach(identityProviders()::removeMapper);
                mappers.cloneMappers(target.getAlias(), draft.getAlias());
                mappers.replaceMaintenanceMappers(draft, request.getMaintenance().getMappers(), policy, maintenanceDelta.plan());
            }
            identityProviders().update(draft);
            if (replaceMappers) {
                identityProviders().getMappersByAliasStream(draft.getAlias()).toList()
                        .forEach(identityProviders()::removeMapper);
                mappers.createDefaultMappers(draft.getAlias(), draft.getProviderId(), request.getMappers(),
                        policy, link.getProfileId() != null);
            }
            IdentityProviderSetupLink revised = loadById(link.getId());
            if (maintenanceDelta != null) revised.setMaintenancePlanJson(writeMaintenancePlan(maintenanceDelta.plan()));
            revised.setTestConfigurationDigest(configurationDigest(draft));
            store().update(revised);
            new ProbeStore(session).remove(oldScope);
            return draftView(revised, draft);
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    private IdentityProviderSetupDraftView draftView(IdentityProviderSetupLink link, IdentityProviderModel draft) {
        IdentityProviderSetupDraftView view = IdentityProviderSetupDraftView.from(draft.getProviderId(), draft.getDisplayName(), draft.getConfig(),
                link.getDraftRevision(), link.getStatus(), link.getPurpose());
        if (!link.isSecurityUpdate()) {
            SetupPolicy policy = frozenPolicy(link);
            try {
                view.setMappers(SetupMappingSelection.readDraftMappers(policy,
                        SetupPolicy.Protocol.valueOf(draft.getProviderId()),
                        identityProviders().getMappersByAliasStream(draft.getAlias()).toList(),
                        policy.allMappings().stream().map(SetupPolicy.MappingRule::target).collect(Collectors.toSet()),
                        link.getProfileId() != null));
            } catch (IllegalArgumentException e) {
                throw error(Status.CONFLICT, "Draft mapping no longer matches the setup profile");
            }
        }
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN) {
            var plan = readMaintenancePlan(link);
            var policy = frozenPolicy(link);
            var capabilities = policy.maintenanceCapabilities();
            view.setMaintenanceClientSecretSelected(plan.clientSecret() && capabilities.contains(MaintenanceCapability.CREDENTIAL_ROTATION));
            var maintenance = new MaintenanceRequest();
            if (plan.displayName() && capabilities.contains(MaintenanceCapability.DISPLAY_NAME))
                maintenance.setDisplayName(draft.getDisplayName());
            var inspection = targetInspection(draft, false, capabilities, policy);
            Map<String,String> selected = new HashMap<>();
            Set<String> keep = new HashSet<>();
            inspection.endpoints().forEach((key, preview) -> {
                if (plan.endpoints().contains(key)) {
                    if (draft.getConfig().get(key).contains("?")) keep.add(key);
                    else selected.put(key, preview);
                }
            });
            if (!selected.isEmpty()) maintenance.setEndpoints(MaintenanceRequest.Endpoints.from(selected));
            if (!keep.isEmpty()) maintenance.setKeepEndpoints(keep);
            if (plan.certificateOperation() != null && capabilities.stream().anyMatch(cap -> cap.name().equals("CERTIFICATE_" + plan.certificateOperation()))) {
                maintenance.setCertificateOperation(plan.certificateOperation());
                maintenance.setSigningCertificates(List.of(draft.getConfig().get("signingCertificate").split(",")));
            }
            var selections = inspection.mappers().stream()
                    .filter(m -> plan.mapperNames().contains(m.getName())).toList();
            if (!selections.isEmpty()) maintenance.setMappers(selections);
            view.setMaintenance(maintenance);
        }
        return view;
    }

    public IdentityProviderSetupTestResponse startTestForLink(String linkId) {
        return startTest(applyLazyExpiry(loadById(linkId)));
    }

    private IdentityProviderSetupTestResponse startTest(IdentityProviderSetupLink link) {
        requireSingleSignOnLink(link);
        requireStatus(link, IdentityProviderSetupStatus.DRAFT_CREATED, IdentityProviderSetupStatus.TEST_STARTED,
                IdentityProviderSetupStatus.TEST_SUCCEEDED);

        IdentityProviderModel idp = requirePendingProvider(link);

        ProbeScope oldScope = currentProbeScope(link, idp);
        if (oldScope == null) throw error(Status.CONFLICT, "Draft provider configuration changed; create a new draft");
        String generation = org.keycloak.models.utils.KeycloakModelUtils.generateId();
        if (!store().tryRotateProbeGeneration(link.getId(), link.getDraftRevision(),
                link.getProbeGeneration(), generation, idp.getInternalId(), link.getTestConfigurationDigest())) {
            throw error(Status.CONFLICT, "Probe was restarted concurrently");
        }
        new ProbeStore(session).remove(oldScope);
        link = loadById(link.getId());
        ProbeScope scope = currentProbeScope(link, idp);
        audit(SetupAuditEventType.TEST_STARTED, link, null);

        IdentityProviderSetupTestResponse response = new IdentityProviderSetupTestResponse();
        response.setTestUrl(urls.probeLogin(idp.getAlias(), new ProbeAttemptService(session).issue(scope, 1)));
        response.setTestReauthUrl(urls.probeLogin(idp.getAlias(), new ProbeAttemptService(session).issue(scope, 2)));
        response.setRevision(link.getDraftRevision());
        response.setStatus(link.getStatus());
        return response;
    }

    public IdentityProviderSetupActivationResponse activateForLink(
            String linkId, IdentityProviderSetupActivationRequest request) {
        return activateLoaded(loadById(linkId), request);
    }

    private IdentityProviderSetupActivationResponse activateLoaded(
            IdentityProviderSetupLink link, IdentityProviderSetupActivationRequest request) {
        requireSingleSignOnLink(link);
        if (link.getStatus() == IdentityProviderSetupStatus.ACTIVATED) {
            return readCompletion(link);
        }
        link = applyLazyExpiry(link);
        SetupPolicy policy = frozenPolicy(link);
        if (link.getProfileId() != null || !policy.additionalMappings().isEmpty()) {
            try { new SetupProfileService(session, realm).validateSnapshot(policy, link.getProfileId() != null); }
            catch (IllegalArgumentException e) { throw error(Status.CONFLICT, "Setup profile mapping authority changed"); }
        }
        IdentityProviderModel probeProvider = requirePendingProvider(link);
        if ((!link.isSecurityUpdate() && probeProvider.getDisplayName() != null)
                || (link.getPurpose() == SetupLinkPurpose.MAINTAIN && readMaintenancePlan(link).displayName())) {
            IdentityProviderSetupDraftRequest.requireDisplayName(probeProvider.getDisplayName());
        }
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(probeProvider.getProviderId()))
            requireOidcAuthentication(policy, probeProvider.getConfig(), Status.CONFLICT);
        if (!link.isSecurityUpdate() || link.getProfileId() != null) {
            try {
                var nativeMappers = identityProviders().getMappersByAliasStream(probeProvider.getAlias()).toList();
                if (link.isSecurityUpdate()) nativeMappers = MaintenanceDelta.profileMappers(policy, probeProvider.getProviderId(), nativeMappers);
                SetupMappingSelection.fromNative(policy, SetupPolicy.Protocol.valueOf(probeProvider.getProviderId()),
                        nativeMappers,
                        policy.allMappings().stream().map(SetupPolicy.MappingRule::target).collect(Collectors.toSet()),
                        link.getProfileId() != null);
            } catch (IllegalArgumentException e) {
                throw error(Status.CONFLICT, "Draft mapping no longer matches the setup profile");
            }
        }
        List<OrganizationModel> organizations = connections.requireOrganizations(link.getOrganizationIds());
        ProbeScope scope = currentProbeScope(link, probeProvider);
        if (scope == null) throw error(Status.CONFLICT, "Draft provider configuration changed; create a new draft");
        IdentityProviderSetupProbeResult probe = new ProbeStore(session).read(scope);
        if (link.getProfileId() != null && policy.mappings().stream().anyMatch(SetupPolicy.MappingRule::required)
                && !Boolean.TRUE.equals(probe.getRequiredClaimsPassed()))
            throw error(Status.CONFLICT, "Required identity claims were not verified");
        ProbeActivationPolicy.requireActivationProof(
                probe, request.isAcceptUntestedRisk(), link.isRequireTwoSuccessfulTests(), link.isSecurityUpdate());
        // A new customer-controlled connection inherits the realm default flow; recheck it at go-live.
        if (!link.isSecurityUpdate()) FirstBrokerLoginFlowPolicy.requireSafe(realm);
        if (!ProbeActivationPolicy.isSuccessful(probe)) {
            audit(SetupAuditEventType.UNTESTED_ACKNOWLEDGED, link, null);
        }
        Set<IdentityProviderSetupStatus> allowed = Set.of(
                IdentityProviderSetupStatus.DRAFT_CREATED,
                IdentityProviderSetupStatus.TEST_STARTED,
                IdentityProviderSetupStatus.TEST_SUCCEEDED);
        requireStatus(link, allowed.toArray(IdentityProviderSetupStatus[]::new));

        us.illimite.keycloak.idpsetup.providers.broker.BrokerFactoryGuard.requireActive(session.getKeycloakSessionFactory());
        if (!store().tryClaimActivation(link.getId(), allowed, Time.currentTime(), scope)) {
            IdentityProviderSetupLink current = loadById(link.getId());
            if (current.getStatus() == IdentityProviderSetupStatus.ACTIVATED) {
                return readCompletion(current);
            }
            throw error(Status.CONFLICT, "Setup activation is already in progress");
        }
        link = loadById(link.getId());

        IdentityProviderModel idp = requirePendingProvider(link);
        if (!scope.equals(currentProbeScope(link, idp))) {
            throw error(Status.CONFLICT, "Draft provider configuration changed during activation");
        }

        if (link.isSecurityUpdate()) {
            return activateSecurityUpdate(link, idp);
        }

        if (link.isProvisioningOffered()) lockTarget(idp.getInternalId());
        // The provider is going live: drop the draft marker so subsequent real logins are no longer intercepted
        // as configuration probes. Activated connections use the default first-broker-login flow.
        idp.setConfig(activatedConfiguration(idp.getConfig(), idp.getProviderId(), !organizations.isEmpty()));
        idp.setFirstBrokerLoginFlowId(null);

        boolean linkedToOrganization = false;
        idp.setHideOnLogin(!link.isShowOnLogin());
        identityProviders().update(idp);
        if (!organizations.isEmpty()) {
            addNativeAssociations(idp, organizations);
            linkedToOrganization = true;
        }

        IdentityProviderSetupActivationResponse response = new IdentityProviderSetupActivationResponse();
        response.setActivated(true);
        response.setLinkedToOrganization(linkedToOrganization);
        response.setStatus(IdentityProviderSetupStatus.ACTIVATED);
        if (link.isProvisioningOffered()) {
            IdentityProviderModel live = targetProviders().getById(idp.getInternalId());
            link.setTargetProviderFingerprint(SetupLinkProvisioningService.targetFingerprint(session, live));
            link.setTargetUpdateRevision(new TargetUpdateGuardRepository(session).snapshot(realm.getId(), live.getInternalId()));
            store().update(link);
        }
        return completeActivation(link, response);
    }

    /**
     * Live configuration for a create invitation's draft: draft-only keys are removed, the connection is marked as
     * setup-established (eligible for delegated update links) and an organization connection is listed on the
     * login page only once its organization is known, so one customer's button never appears to every tenant.
     */
    static Map<String, String> activatedConfiguration(Map<String, String> draft, String providerType,
            boolean organizationScoped) {
        Map<String, String> live = new HashMap<>(draft == null ? Map.of() : draft);
        live.remove(SETUP_LINK_ID_CONFIG_KEY);
        live.remove(SETUP_SELECTED_DOMAIN_CONFIG_KEY);
        live.remove(IdentityProviderSetupDraftView.REQUEST_SIGNING_REQUIRED_CONFIG_KEY);
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(providerType)) live.remove("prompt");
        live.put(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY, "true");
        if (organizationScoped) live.put(OrganizationModel.HIDE_IDP_ON_LOGIN_WHEN_ORGANIZATION_UNKNOWN, "true");
        return live;
    }

    /**
     * Activates a security-update draft: applies a credential-only delta from the hidden draft clone onto
     * the live target provider, then removes the draft. The live provider's identity is preserved end-to-end -
     * its alias, first-broker-login flow, enabled/hidden state, organization linkage, and mappers are all left
     * untouched; only the single protocol credential class the setup user rotated changes.
     */
    private IdentityProviderSetupActivationResponse activateSecurityUpdate(IdentityProviderSetupLink link, IdentityProviderModel draft) {
        lockTarget(link);
        IdentityProviderModel target = requireTargetProvider(link);
        if (!new TargetUpdateGuardRepository(session).advance(realm.getId(), target.getInternalId(), link.getTargetUpdateRevision()))
            throw error(Status.CONFLICT, "Another update has already changed this connection");

        // Re-derive the fixed allowlist from the target protocol and take values only from this link's owned,
        // probe-validated draft. Structural keys never enter the delta and cannot be copied onto the target.
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN) {
            MaintenanceDelta.Plan plan = readMaintenancePlan(link);
            SetupPolicy policy = frozenPolicy(link);
            var managedMappers = mappers.validateManagedMappers(target, policy, plan);
            target.setConfig(MaintenanceDelta.activation(target, draft, plan, policy));
            if (plan.displayName()) target.setDisplayName(draft.getDisplayName());
            mappers.applyMaintenanceMappers(target, draft, policy, plan, managedMappers);
        } else {
            target.setConfig(CredentialDelta.fromOwnedDraft(target, draft).applyTo(target.getConfig()));
        }
        if ("oidc".equals(target.getProviderId())) target.getConfig().put(IdentityProviderSetupLink.NETWORK_GUARD_CONFIG_KEY, "true");
        identityProviders().update(target);

        // The draft only ever existed as a hidden probe target; remove it (and its mappers) now that the live
        // provider carries its config.
        removeProvider(draft);

        IdentityProviderSetupActivationResponse response = new IdentityProviderSetupActivationResponse();
        response.setActivated(true);
        response.setLinkedToOrganization(false);
        response.setStatus(IdentityProviderSetupStatus.ACTIVATED);
        return completeActivation(link, response);
    }

    private IdentityProviderSetupActivationResponse completeActivation(
            IdentityProviderSetupLink link, IdentityProviderSetupActivationResponse response) {
        String json;
        try {
            json = JsonSerialization.writeValueAsString(response);
        } catch (IOException e) {
            throw new IllegalStateException("Could not serialize activation completion", e);
        }
        if (!store().tryCompleteActivation(link.getId(), json, Time.currentTime())) {
            throw error(Status.CONFLICT, "Setup activation ownership was lost");
        }
        clearProbe(link);
        audit(switch (link.getPurpose()) {
            case MAINTAIN -> SetupAuditEventType.MAINTENANCE_COMPLETED;
            case ROTATE_CREDENTIALS -> SetupAuditEventType.CREDENTIALS_ROTATED;
            default -> SetupAuditEventType.ACTIVATED;
        }, link, null);
        return response;
    }

    private IdentityProviderSetupActivationResponse readCompletion(IdentityProviderSetupLink link) {
        if (link.getCompletionResult() == null || link.getCompletionResult().isBlank()) {
            throw error(Status.CONFLICT, "Setup activation completion is being reconciled");
        }
        try {
            return JsonSerialization.readValue(
                    link.getCompletionResult(), IdentityProviderSetupActivationResponse.class);
        } catch (IOException e) {
            throw new IllegalStateException("Stored activation completion is invalid", e);
        }
    }

    /** The issuer names a new connection; the customer's wizard no longer sends a display name. */
    static void requireIssuerDisplayName(IdentityProviderSetupLink link, String requestedDisplayName) {
        if (link.getPurpose() == SetupLinkPurpose.CREATE && requestedDisplayName != null)
            throw new IdentityProviderSetupException("display_name_fixed",
                    "The person who sent this link sets the connection's display name", Status.BAD_REQUEST);
    }

    /** Single sign-on configuration, testing and activation are never available on an add-provisioning link. */
    static void requireSingleSignOnLink(IdentityProviderSetupLink link) {
        if (link.getPurpose() == SetupLinkPurpose.PROVISION)
            throw new IdentityProviderSetupException("sso_not_offered",
                    "This link only adds provisioning to an existing connection", Status.CONFLICT);
    }

    public void cancelForLink(String linkId) {
        cancel(loadById(linkId));
    }

    private void cancel(IdentityProviderSetupLink link) {
        if (link.getStatus().isTerminal()) {
            return;
        }
        removePendingProvider(link);
        clearProbe(link);
        link.setStatus(IdentityProviderSetupStatus.REVOKED);
        link.setRevokedAt(Time.currentTime());
        store().update(link);
        audit(SetupAuditEventType.CANCELLED, link, null);
    }

    /**
     * @return the latest probe verdict for the authorized {@code linkId}, or an empty (unavailable) result if no
     * probe has completed yet. The probe itself is captured by the First Broker Login authenticator.
     */
    public IdentityProviderSetupProbeResult getProbeResultForLink(String linkId) {
        return getProbeResult(loadById(linkId));
    }

    private IdentityProviderSetupProbeResult getProbeResult(IdentityProviderSetupLink link) {
        IdentityProviderModel draft = resolvePendingProvider(link);
        ProbeScope scope = draft == null ? null : currentProbeScope(link, draft);
        if (scope == null) {
            IdentityProviderSetupProbeResult empty = new IdentityProviderSetupProbeResult();
            empty.setVerdict(IdentityProviderSetupProbeResult.Verdict.NONE);
            return empty;
        }
        IdentityProviderSetupProbeResult result = new ProbeStore(session).read(scope);
        result.setDetails(new us.illimite.keycloak.idpsetup.repositories.probes.ProbeDetailsStore(session).read(scope));
        return result;
    }

    private String configurationDigest(IdentityProviderModel provider) {
        return ProbeConfigurationFingerprint.compute(provider,
                identityProviders().getMappersByAliasStream(provider.getAlias()));
    }

    private void clearProbe(IdentityProviderSetupLink link) {
        if (link.getDraftRevision() < 1 || link.getProbeGeneration() == null
                || link.getPendingProviderInternalId() == null || link.getTestConfigurationDigest() == null) return;
        new ProbeStore(session).remove(new ProbeScope(link.getRealmId(), link.getId(), link.getDraftRevision(),
                link.getProbeGeneration(), link.getPendingProviderInternalId(), link.getTestConfigurationDigest()));
    }

    private ProbeScope currentProbeScope(IdentityProviderSetupLink link, IdentityProviderModel provider) {
        if (link.getDraftRevision() < 1 || link.getProbeGeneration() == null
                || !provider.isEnabled() || !Boolean.TRUE.equals(provider.isHideOnLogin()) || !provider.getOrganizationIds().isEmpty()
                || !link.getId().equals(provider.getConfig().get(SETUP_LINK_ID_CONFIG_KEY))
                || !Objects.equals(provider.getFirstBrokerLoginFlowId(), SetupProbeFlow.ensureFlow(session, realm).getId())
                || !Objects.equals(link.getPendingProviderInternalId(), provider.getInternalId())
                || !Objects.equals(link.getTestConfigurationDigest(), configurationDigest(provider))) return null;
        SetupTestClient.ensure(session, realm);
        return new ProbeScope(link.getRealmId(), link.getId(), link.getDraftRevision(), link.getProbeGeneration(),
                provider.getInternalId(), link.getTestConfigurationDigest());
    }

    /**
     * Revalidates one scheduled candidate under its row lock before acting on the current native state.
     */
    public void maintainDueLink(SetupLinkRepository.DueWork work, String id, int cutoff, int now) {
        var repository = store();
        var link = repository.lockById(id);
        if (link == null || !realm.getId().equals(link.getRealmId())) return;
        switch (work) {
            case EXPIRE -> {
                if (link.getStatus().isTerminal() || link.getStatus() == IdentityProviderSetupStatus.ACTIVATING
                        || link.getExpiresAt() >= cutoff) return;
                removePendingProvider(link);
                clearProbe(link);
                link.setStatus(IdentityProviderSetupStatus.EXPIRED);
                repository.update(link);
                audit(SetupAuditEventType.LINK_EXPIRED, link, null);
            }
            case PURGE_EXPIRED -> {
                if (link.getStatus() != IdentityProviderSetupStatus.EXPIRED || link.getExpiresAt() >= cutoff) return;
                removePendingProvider(link);
                clearProbe(link);
                repository.removeExpired(link.getId(), cutoff);
            }
            case RECONCILE -> {
                if (link.getStatus() != IdentityProviderSetupStatus.ACTIVATING || link.getActivatingAt() == null
                        || link.getActivatingAt() >= cutoff) return;
                reconcileClaim(repository, link, now);
            }
        }
    }

    private void reconcileClaim(SetupLinkRepository repository, IdentityProviderSetupLink link, int now) {
        var decision = SetupMaintenance.decide(resolvePendingProvider(link) != null,
                link.getCompletionResult() != null && !link.getCompletionResult().isBlank());
        switch (decision) {
            case FINALIZE -> {
                if (repository.tryCompleteActivation(link.getId(), link.getCompletionResult(), now))
                    audit(SetupAuditEventType.RECONCILED, link, null);
            }
            case RESET -> {
                var predecessor = link.getActivationPredecessor() == null
                        ? IdentityProviderSetupStatus.DRAFT_CREATED : link.getActivationPredecessor();
                if (repository.tryTransition(link.getId(), IdentityProviderSetupStatus.ACTIVATING, predecessor))
                    audit(SetupAuditEventType.RECONCILED, link, null);
            }
            case FAIL -> {
                link.setStatus(IdentityProviderSetupStatus.FAILED);
                link.setLastError("activation_state_ambiguous");
                repository.update(link);
                audit(SetupAuditEventType.FAILED, link, null);
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------------------------------------------

    private IdentityProviderSetupLink requireActiveById(String linkId) {
        IdentityProviderSetupLink link = applyLazyExpiry(loadById(linkId));
        requireStatus(link, IdentityProviderSetupStatus.ACTIVE);
        return link;
    }

    private IdentityProviderSetupLink loadById(String linkId) {
        IdentityProviderSetupLink link = linkId == null ? null : store().getById(linkId);
        if (link == null || !realm.getId().equals(link.getRealmId())) {
            throw error(Status.NOT_FOUND, "Setup link not found");
        }
        return link;
    }

    private IdentityProviderSetupLink applyLazyExpiry(IdentityProviderSetupLink link) {
        if (!link.getStatus().isTerminal() && link.getExpiresAt() < Time.currentTime()) {
            removePendingProvider(link);
            clearProbe(link);
            link.setStatus(IdentityProviderSetupStatus.EXPIRED);
            store().update(link);
            audit(SetupAuditEventType.LINK_EXPIRED, link, null);
            throw new IdentityProviderSetupException.ExpiredAfterCleanup();
        }
        if (link.getStatus() == IdentityProviderSetupStatus.EXPIRED) {
            throw error(Status.GONE, "Setup link has expired");
        }
        if (link.getStatus() == IdentityProviderSetupStatus.REVOKED) {
            throw error(Status.GONE, "Setup link has been revoked");
        }
        if (link.getStatus() == IdentityProviderSetupStatus.ACTIVATED) {
            throw error(Status.CONFLICT, "Setup link has already been used");
        }
        return link;
    }

    private void requireStatus(IdentityProviderSetupLink link, IdentityProviderSetupStatus... allowed) {
        for (IdentityProviderSetupStatus status : allowed) {
            if (link.getStatus() == status) {
                return;
            }
        }
        throw error(Status.CONFLICT, "Setup link is not in a valid state for this operation");
    }

    /**
     * Resolves the pending provider for a link, enforcing that the provider actually belongs to this link via
     * the {@link #SETUP_LINK_ID_CONFIG_KEY} marker. This prevents a ticket from ever touching an arbitrary IdP.
     */
    private IdentityProviderModel resolvePendingProvider(IdentityProviderSetupLink link) {
        if (link.getPendingIdentityProviderAlias() == null) {
            return null;
        }
        IdentityProviderModel idp = identityProviders().getByAlias(link.getPendingIdentityProviderAlias());
        if (idp == null || !link.getId().equals(idp.getConfig().get(SETUP_LINK_ID_CONFIG_KEY))
                || !idp.isEnabled() || !Boolean.TRUE.equals(idp.isHideOnLogin()) || !idp.getOrganizationIds().isEmpty()
                || link.getPendingProviderInternalId() != null && !link.getPendingProviderInternalId().equals(idp.getInternalId())) {
            return null;
        }
        return idp;
    }

    private IdentityProviderModel requirePendingProvider(IdentityProviderSetupLink link) {
        IdentityProviderModel idp = resolvePendingProvider(link);
        if (idp == null) {
            throw error(Status.CONFLICT, "No draft identity provider exists for this setup link");
        }
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(idp.getProviderId())) {
            String method;
            try { method = OidcConfigurationPolicy.authMethod(idp.getConfig().get("clientAuthMethod")); }
            catch (IllegalArgumentException e) { throw error(Status.CONFLICT, "Draft OIDC authentication method is invalid"); }
            ProtocolConfigurationPolicy.requireLiteralOidcSecret(idp.getConfig().get("clientSecret"));
        }
        requireUpdateDraftSettings(link, idp);
        return idp;
    }

    private void requireUpdateDraftSettings(IdentityProviderSetupLink link, IdentityProviderModel draft) {
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN)
            MaintenanceDelta.requireDraftSettings(requireTargetProvider(link), draft, readMaintenancePlan(link));
        else if (link.getPurpose() == SetupLinkPurpose.ROTATE_CREDENTIALS && "saml".equals(draft.getProviderId()))
            SamlConfigurationPolicy.requireStaticCertificateVerification(draft);
    }

    void requireOidcAuthentication(SetupPolicy policy, Map<String, String> config, Status failureStatus) {
        String method;
        try {
            method = OidcConfigurationPolicy.authMethod(config.get("clientAuthMethod"));
            policy.requireOidcAuthMethod(method);
            if (OidcConfigurationPolicy.SECRET_JWT.equals(method)
                    && (config.get("clientAssertionAudience") == null
                    || (!java.util.Objects.equals(config.get("tokenUrl"), config.get("clientAssertionAudience"))
                    && !java.util.Objects.equals(config.get("issuer"), config.get("clientAssertionAudience")))))
                throw new IllegalArgumentException("Invalid client assertion audience");
            if (OidcConfigurationPolicy.SECRET_JWT.equals(method)) {
                String secret = ProtocolConfigurationPolicy.requireLiteralOidcSecret(config.get("clientSecret"));
                if (secret.getBytes(java.nio.charset.StandardCharsets.UTF_8).length < 32
                        || !"HS256".equals(config.get("clientAssertionSigningAlg")))
                    throw new IllegalArgumentException("Invalid secret JWT configuration");
            } else {
                ProtocolConfigurationPolicy.requireLiteralOidcSecret(config.get("clientSecret"));
                if (config.containsKey("clientAssertionSigningAlg") || config.containsKey("clientAssertionAudience"))
                    throw new IllegalArgumentException("Unexpected client assertion algorithm");
            }
        } catch (RuntimeException e) {
            throw error(failureStatus, "OIDC client authentication is invalid or outside the setup profile");
        }
    }

    private void removePendingProvider(IdentityProviderSetupLink link) {
        IdentityProviderModel idp = resolvePendingProvider(link);
        if (idp != null) {
            removeProvider(idp);
        }
    }

    /**
     * Resolves the live provider a security-update link is bound to, failing if it has disappeared or is itself
     * an unactivated draft. Never returns a draft, so a security update can only ever rotate a real, live provider.
     */
    private IdentityProviderModel requireTargetProvider(IdentityProviderSetupLink link) {
        String targetId = link.getTargetProviderInternalId();
        IdentityProviderModel target = targetId == null ? null : targetProviders().getById(targetId);
        if (target == null) {
            throw error(Status.CONFLICT, "The identity provider this link updates no longer exists");
        }
        if ("oidc".equals(target.getProviderId())) {
            try { OidcConfigurationPolicy.authMethod(target.getConfig().get("clientAuthMethod")); }
            catch (IllegalArgumentException retired) { throw error(Status.CONFLICT, "Existing OIDC authentication is unsupported; ask the realm owner to configure a secret-based method"); }
        }
        if (isDraft(target)) {
            throw error(Status.CONFLICT, "The identity provider this link updates has not been activated");
        }
        connections.requireOrganizations(link.getOrganizationIds());
        if (link.getPurpose() == SetupLinkPurpose.MAINTAIN && !target.isEnabled()
                || !link.getOrganizationIds().equals(ConnectionAccessService.organizationIds(target))
                || link.getTargetProviderFingerprint() == null
                || !link.getTargetProviderFingerprint().equals(targetFingerprint(target))) {
            throw error(Status.CONFLICT, "The identity provider changed after this setup link was issued");
        }
        return target;
    }

    /**
     * @return a clone of the target provider's config suitable for seeding a hidden draft: the draft-ownership
     * marker (never present on a live provider) and the organization routing keys are stripped, since the draft
     * is never organization-linked and the update must not change routing.
     */
    private String targetFingerprint(IdentityProviderModel target) {
        List<String> routing = new ArrayList<>();
        for (String organizationId : target.getOrganizationIds()) {
            OrganizationModel organization = connections.findOrganization(organizationId);
            if (organization == null) { routing.add("missing:" + organizationId); continue; }
            routing.add("organization:" + organizationId + ":" + organization.isEnabled());
            organization.getDomains().forEach(domain -> routing.add("domain:" + domain.getName() + ":"
                    + domain.isVerified() + ":" + domain.getIdentityProviderAlias() + ":" + domain.isAutoRedirect()));
            organization.getIdentityProviders().map(IdentityProviderModel::getInternalId).sorted()
                    .forEach(id -> routing.add("association:" + organizationId + ":" + id));
        }
        return TargetFingerprint.compute(target, targetProviders().getMappersByAliasStream(target.getAlias()), routing);
    }

    /** Serializes competing extension activations on the actual native target row across cluster nodes. */
    private void lockTarget(IdentityProviderSetupLink link) {
        lockTarget(link.getTargetProviderInternalId());
    }

    private void lockTarget(String providerId) {
        if (!new NativeIdentityProviderRepository(session).lockTarget(realm.getId(), providerId))
            throw error(Status.CONFLICT, "Target connection no longer exists");
    }

    private static String writeMaintenancePlan(MaintenanceDelta.Plan plan) {
        try { return JsonSerialization.writeValueAsString(plan); }
        catch (IOException e) { throw new IllegalStateException("Could not persist maintenance plan", e); }
    }
    private static MaintenanceDelta.Plan readMaintenancePlan(IdentityProviderSetupLink link) {
        try {
            if (link.getMaintenancePlanJson() == null) throw new IOException("Missing plan");
            return JsonSerialization.readValue(link.getMaintenancePlanJson(), MaintenanceDelta.Plan.class);
        } catch (IOException | IllegalArgumentException e) { throw error(Status.CONFLICT, "Maintenance plan unavailable"); }
    }

    public TargetInspection inspectTarget(String targetId, String organizationId, SetupLinkActor actor) {
        IdentityProviderModel target = targetProviders().getById(targetId);
        if (target == null || isDraft(target)) throw error(Status.NOT_FOUND, "Target connection unavailable");
        Set<String> owners = ConnectionAccessService.organizationIds(target);
        String requestedScope = organizationId == null || organizationId.isBlank() ? null : organizationId;
        if (requestedScope != null && !owners.contains(requestedScope)
                || requestedScope == null && owners.size() == 1)
            throw error(Status.NOT_FOUND, "Target connection unavailable");
        if (owners.isEmpty()) actor.requirePlatformAdmin();
        else connections.requireOrganizations(owners).forEach(actor::requireManage);
        return targetInspection(target, false, Set.of(MaintenanceCapability.ENDPOINTS), null);
    }

    public TargetInspection inspectTargetForLink(String linkId) {
        IdentityProviderSetupLink link = loadById(linkId);
        if (link.getStatus() != IdentityProviderSetupStatus.ACTIVATED) link = applyLazyExpiry(link);
        if (!link.isSecurityUpdate()) throw error(Status.BAD_REQUEST, "Target inspection requires an update link");
        requireStatus(link, IdentityProviderSetupStatus.ACTIVE, IdentityProviderSetupStatus.DRAFT_CREATED,
                IdentityProviderSetupStatus.TEST_STARTED, IdentityProviderSetupStatus.TEST_SUCCEEDED,
                IdentityProviderSetupStatus.ACTIVATED);
        IdentityProviderModel target = targetProviders().getById(link.getTargetProviderInternalId());
        if (target == null || isDraft(target)
                || !link.getOrganizationIds().equals(ConnectionAccessService.organizationIds(target)))
            throw error(Status.CONFLICT, "Target connection unavailable");
        SetupPolicy policy = frozenPolicy(link);
        boolean drift = !Objects.equals(link.getTargetProviderFingerprint(), targetFingerprint(target));
        return targetInspection(target, drift, maintenanceCapabilities(link, policy), policy);
    }

    private static Set<MaintenanceCapability> maintenanceCapabilities(IdentityProviderSetupLink link, SetupPolicy policy) {
        return link.getPurpose() == SetupLinkPurpose.MAINTAIN ? policy.maintenanceCapabilities() : Set.of();
    }

    private TargetInspection targetInspection(IdentityProviderModel target, boolean drift,
            Set<MaintenanceCapability> capabilities, SetupPolicy policy) {
        Map<String,String> config = target.getConfig();
        List<TargetInspection.Certificate> certificates = new ArrayList<>();
        String status = drift ? "DRIFT" : !target.isEnabled() ? "DISABLED" : "READY";
        String configured = config.get("signingCertificate");
        if (configured != null && !configured.isBlank()) {
            try {
                var now = java.time.Instant.now();
                for (var cert : CertificateSetPolicy.parse(List.of(configured.split(",", -1)))) {
                    String state = cert.notBefore() > now.getEpochSecond() ? "NOT_YET_VALID"
                            : cert.notAfter() < now.getEpochSecond() ? "EXPIRED"
                            : cert.notAfter() < now.plusSeconds(30L * 86400).getEpochSecond() ? "EXPIRING" : "CURRENT";
                    certificates.add(new TargetInspection.Certificate(cert.fingerprint(), cert.notBefore(), cert.notAfter(), state));
                }
                if ("READY".equals(status) && certificates.stream().noneMatch(c -> "CURRENT".equals(c.status()) || "EXPIRING".equals(c.status()))) status = "NO_CURRENT_CERTIFICATE";
                else if ("READY".equals(status) && certificates.stream().anyMatch(c -> !"CURRENT".equals(c.status()))) status = "CERTIFICATE_ATTENTION";
            } catch (RuntimeException e) { if ("READY".equals(status)) status = "INVALID_CERTIFICATE"; }
        } else if ("saml".equals(target.getProviderId()) && "READY".equals(status)) status = "MISSING_CERTIFICATE";
        Map<String,String> endpoints = new java.util.TreeMap<>();
        Set<String> fields = capabilities.contains(MaintenanceCapability.ENDPOINTS)
                ? MaintenanceDelta.editableEndpoints(target) : Set.of();
        for (String key : fields) if (config.get(key) != null) {
            try {
                URI uri = URI.create(config.get(key));
                if (("https".equalsIgnoreCase(uri.getScheme()) || deploymentPolicy.developmentMode() && "http".equalsIgnoreCase(uri.getScheme()))
                        && uri.getHost() != null && uri.getUserInfo() == null && uri.getFragment() == null)
                    endpoints.put(key, uri.toASCIIString().split("\\?", 2)[0]);
            } catch (IllegalArgumentException ignored) { }
        }
        List<IdentityProviderSetupDraftRequest.SetupMapper> mappings = new ArrayList<>();
        if (policy != null && capabilities.contains(MaintenanceCapability.PROFILE_MAPPINGS)) {
            for (var mapper : targetProviders().getMappersByAliasStream(target.getAlias()).toList()) {
                var rule = policy.mappings().stream().filter(r -> r.id().equals(mapper.getName()) && !"username".equalsIgnoreCase(r.target())).findFirst().orElse(null);
                if (rule == null) continue;
                try {
                    if (!MaintenanceDelta.managedMapper(mapper, policy, target.getProviderId(), Set.of(rule.id()))) continue;
                    var selected = new IdentityProviderSetupDraftRequest.SetupMapper();
                    selected.setName(rule.id()); selected.setUserAttribute(rule.target());
                    if ("oidc".equals(target.getProviderId())) {
                        selected.setSourceKind(SetupPolicy.SourceKind.OIDC_CLAIM);
                        selected.setAttributeName(MappingSourceNames.editableOidcClaim(mapper.getConfig().get(AbstractClaimMapper.CLAIM)));
                    }
                    else {
                        boolean friendly = mapper.getConfig().get("attribute.friendly.name") != null;
                        selected.setSourceKind(friendly ? SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME : SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME);
                        selected.setAttributeName(mapper.getConfig().get(friendly ? "attribute.friendly.name" : "attribute.name"));
                    }
                    mappings.add(selected);
                } catch (RuntimeException ignored) { }
            }
        }
        boolean clientSecretRotationSupported = false;
        if ("oidc".equals(target.getProviderId())) {
            try { OidcConfigurationPolicy.authMethod(config.get("clientAuthMethod")); clientSecretRotationSupported = true; }
            catch (us.illimite.keycloak.idpsetup.errors.ProtocolValidationException ignored) { }
        }
        boolean certificateChangesSupported = SamlConfigurationPolicy.verifiesWithStaticCertificates(target);
        return new TargetInspection(target.getProviderId(), target.getDisplayName(), target.isEnabled(), status, drift,
                clientSecretRotationSupported, certificateChangesSupported, SamlConfigurationPolicy.backchannelLogoutOwnerManaged(target),
                Map.of("clientSecret", config.get("clientSecret") != null && !config.get("clientSecret").isBlank(),
                        "signingCertificate", configured != null && !configured.isBlank()), List.copyOf(certificates),
                Map.copyOf(endpoints), List.copyOf(mappings), policy == null ? Set.of() : capabilities);
    }

    private Map<String, String> cloneTargetConfigForDraft(IdentityProviderModel target) {
        Map<String, String> seed = new HashMap<>();
        if (target.getConfig() != null) {
            seed.putAll(target.getConfig());
        }
        seed.remove(SETUP_LINK_ID_CONFIG_KEY);
        seed.remove(SETUP_SELECTED_DOMAIN_CONFIG_KEY);
        ORG_ROUTING_CONFIG_KEYS.forEach(seed::remove);
        return seed;
    }

    /** @return {@code true} if {@code idp} is an unactivated self-service draft (carries the ownership marker). */
    private static boolean isDraft(IdentityProviderModel idp) {
        return idp.getConfig() != null && idp.getConfig().containsKey(SETUP_LINK_ID_CONFIG_KEY);
    }

    private void removeProvider(IdentityProviderModel idp) {
        String alias = idp.getAlias();
        identityProviders().getMappersByAliasStream(alias).collect(Collectors.toList())
                .forEach(mapper -> identityProviders().removeMapper(mapper));
        session.users().preRemove(realm, idp);
        identityProviders().remove(alias);
    }

    private IdentityProviderRepresentation toIdentityProviderRepresentation(
            IdentityProviderSetupDraftRequest request,
            String alias,
            String linkId,
            Map<String, String> baseConfig,
            boolean credentialRotation) {
        IdentityProviderRepresentation rep = new IdentityProviderRepresentation();
        rep.setAlias(alias);
        rep.setProviderId(request.getProviderType());
        rep.setDisplayName(request.getDisplayName());
        rep.setEnabled(true);
        rep.setHideOnLogin(true);

        Map<String, String> config = new HashMap<>();
        if (baseConfig != null) {
            config.putAll(baseConfig);
        }
        if (!credentialRotation) {
            config.putAll(ProtocolConfigurationPolicy.forProvider(request.getProviderType())
                    .createConfiguration(request));
        }
        config.put(SETUP_LINK_ID_CONFIG_KEY, linkId);
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(request.getProviderType())) {
            // Static provider prompt overrides the authentication session's prompt in Keycloak.
            config.put("prompt", "login");
            config.put(IdentityProviderSetupLink.NETWORK_GUARD_CONFIG_KEY, "true");
        }
        rep.setConfig(config);
        return rep;
    }

    private OrganizationSummary toOrganizationSummary(OrganizationModel organization) {
        List<String> domains = organization.getDomains()
                .map(OrganizationDomainModel::getName)
                .sorted()
                .toList();
        return new OrganizationSummary(
                organization.getId(),
                organization.getName(),
                organization.getAlias(),
                domains);
    }

    private IdentityProviderTargetSummary toTargetSummary(IdentityProviderModel provider) {
        return new IdentityProviderTargetSummary(
                provider.getInternalId(),
                provider.getAlias(),
                provider.getDisplayName(),
                provider.getProviderId(),
                ConnectionAccessService.organizationIds(provider).size() == 1 ? ConnectionAccessService.organizationIds(provider).iterator().next() : null,
                ConnectionAccessService.organizationIds(provider).stream().sorted().toList(),
                us.illimite.keycloak.scim.config.ProvisioningFeature.available(session)
                        && new us.illimite.keycloak.scim.services.ConnectionProvisioning(session)
                                .activeForProvider(provider.getInternalId()));
    }

    private PageRequest requirePage(Integer first, Integer max) {
        try {
            return PageRequest.of(first, max);
        } catch (IllegalArgumentException e) {
            throw error(Status.BAD_REQUEST, e.getMessage());
        }
    }

    private IdentityProviderSetupLinkRepresentation toAdminRepresentation(IdentityProviderSetupLink link, OrganizationModel organization) {
        IdentityProviderSetupLinkRepresentation rep = new IdentityProviderSetupLinkRepresentation();
        rep.setId(link.getId());
        rep.setPurpose(link.getPurpose());
        rep.setRequireTwoSuccessfulTests(link.isRequireTwoSuccessfulTests());
        rep.setProvisioningOffered(SetupLinkProvisioningService.provisioningOffered(link, true));
        rep.setProvisioningWithdrawn(link.getProvisioningWithdrawnAt() != null);
        rep.setProvisioningScopes(SetupLinkProvisioningService.scopeList(link));
        rep.setConnectionDisplayName(link.getConnectionDisplayName());
        rep.setShowOnLoginPage(link.isShowOnLogin());
        rep.setProvisioningEnabled(link.getProvisioningConnectionId() != null);
        rep.setProfileId(link.getProfileId());
        rep.setProfileRevision(link.getProfileRevision());
        rep.setTargetIdentityProviderAlias(link.getTargetProviderAliasSnapshot());
        rep.setConnectionId(link.getPurpose() == SetupLinkPurpose.CREATE
                ? link.getPendingProviderInternalId() : link.getTargetProviderInternalId());
        rep.setOrganizationId(link.getOrganizationId());
        rep.setOrganizationIds(link.getOrganizationIds().stream().sorted().toList());
        rep.setOrganizationDisplayName(organization == null ? null : organization.getName());
        if (link.isShared() && realm.isOrganizationsEnabled()) {
            OrganizationProvider provider = session.getProvider(OrganizationProvider.class);
            rep.setOrganizationDisplayName(link.getOrganizationIds().stream().map(id -> {
                OrganizationModel scoped = provider == null ? null : provider.getById(id);
                return scoped == null || scoped.getName() == null ? id : scoped.getName();
            }).sorted().collect(Collectors.joining(", ")));
        }
        rep.setAllowedProviderTypes(link.getAllowedProviderTypes());
        rep.setPendingIdentityProviderAlias(link.getPendingIdentityProviderAlias());
        rep.setCreatedByUserId(link.getCreatedByUserId());
        rep.setCreatedByUsername(resolveUsername(link.getCreatedByUserId()));
        rep.setCreatedAt(link.getCreatedAt());
        rep.setExpiresAt(link.getExpiresAt());
        rep.setUsedAt(link.getUsedAt());
        rep.setRevokedAt(link.getRevokedAt());
        rep.setStatus(link.getStatus());
        rep.setLastError(link.getLastError());
        return rep;
    }

    /**
     * @return the username of the creating admin, or {@code null} if the id is blank or the user no longer exists
     * (e.g. the admin account was deleted). Display-only; never used for authorization.
     */
    private String resolveUsername(String userId) {
        if (userId == null || userId.isBlank()) {
            return null;
        }
        UserModel user = session.users().getUserById(realm, userId);
        return user == null ? null : user.getUsername();
    }

    private List<String> normalizeProviderTypes(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return List.of(SAMLIdentityProviderFactory.PROVIDER_ID, OIDCIdentityProviderFactory.PROVIDER_ID);
        }
        List<String> result = new ArrayList<>();
        for (String type : requested) {
            if (!SUPPORTED_PROVIDER_TYPES.contains(type)) {
                throw error(Status.BAD_REQUEST, "Unsupported provider type: " + type);
            }
            if (!result.contains(type)) {
                result.add(type);
            }
        }
        return result;
    }

    /** Every issued link carries an integrity-checked policy snapshot, including the generic policy. */
    static SetupPolicy frozenPolicy(IdentityProviderSetupLink link) {
        if (link.getPolicySnapshotJson() == null || link.getPolicyHash() == null)
            throw new IllegalStateException("Incomplete setup policy snapshot");
        if ((link.getProfileId() == null) != (link.getProfileRevision() == null)
                || link.getProfileRevision() != null && link.getProfileRevision() < 1)
            throw new IllegalStateException("Incomplete setup profile reference");
        SetupPolicy policy = SetupPolicy.parse(link.getPolicySnapshotJson());
        if (!policy.hash().equals(link.getPolicyHash())) throw new IllegalStateException("Setup policy integrity check failed");
        if (policy.domains().verificationRequired() || policy.domains().routingPublicationAllowed())
            throw new IdentityProviderSetupException("retired_domain_policy",
                    "Ask the issuer for a new invitation without retired DNS requirements", Status.CONFLICT);
        if (link.getActivationPolicyJson() != null && !link.getActivationPolicyJson().isEmpty())
            throw new IdentityProviderSetupException("retired_activation_policy",
                    "Ask the issuer for a replacement invitation without the retired activation policy", Status.CONFLICT);
        if (policy.allowedOidcAuthMethods().contains(SetupPolicy.OidcAuthMethod.private_key_jwt))
            throw new IdentityProviderSetupException("retired_oidc_authentication",
                    "Ask the issuer for a replacement invitation using secret-based OIDC authentication", Status.CONFLICT);
        return policy;
    }

    private SetupLinkRepository store() {
        return new SetupLinkRepository(session);
    }

    public IdentityProviderSetupLink prepareSessionExchange(String capabilityHash) {
        IdentityProviderSetupLink link = store().lockByTokenHash(realm.getId(), capabilityHash);
        int now = Time.currentTime();
        if (link == null || link.getExpiresAt() <= now || link.getStatus() == null || link.getStatus().isTerminal()
                || link.getStatus() == IdentityProviderSetupStatus.ACTIVATING) {
            throw new IdentityProviderSetupException("invalid_setup_session", "Setup session is invalid", Status.NOT_FOUND);
        }
        if (link.getExchangedAt() == null || link.getSessionExpiresAt() != null && link.getSessionExpiresAt() > now) return link;
        if (link.getPendingIdentityProviderAlias() != null) {
            // Reusing a stable callback alias must never delete a provider we no longer own.
            requirePendingProvider(link);
        }
        clearProbe(link);
        removePendingProvider(link);
        link.setPendingIdentityProviderAlias(null);
        link.setPendingProviderInternalId(null);
        link.setProbeGeneration(null);
        link.setTestConfigurationDigest(null);
        link.setMaintenancePlanJson(null);
        link.setCompletionResult(null);
        link.setActivationPredecessor(null);
        link.setActivatingAt(null);
        link.setLastError(null);
        link.setSessionTokenHash(null);
        link.setCsrfTokenHash(null);
        link.setSessionExpiresAt(null);
        link.setExchangedAt(null);
        link.setStatus(IdentityProviderSetupStatus.ACTIVE);
        store().update(link);
        return link;
    }

    /** Records a fresh browser session after its hashes have been installed. */
    public void recordLinkExchange(String linkId) {
        audit(SetupAuditEventType.LINK_EXCHANGED, loadById(linkId), null);
    }

    private void audit(SetupAuditEventType type, IdentityProviderSetupLink link, String actorId) {
        boolean failed = type == SetupAuditEventType.FAILED || type == SetupAuditEventType.TEST_FAILED;
        new SetupAuditService(session).recordForLink(link, type, actorId, failed ? Outcome.FAILED : Outcome.SUCCESS,
                failed ? link.getLastError() : null);
    }

    /** Pinned native JPA reads bypass cached Infinispan models after acquiring the native row lock.
     * Writes continue through the normal provider so Keycloak publishes cache invalidations. */
    private IdentityProviderStorageProvider targetProviders() {
        return session.getProvider(IdentityProviderStorageProvider.class, "jpa");
    }

    private IdentityProviderStorageProvider identityProviders() {
        return session.identityProviders();
    }

    private OrganizationProvider organizationProvider() {
        return session.getProvider(OrganizationProvider.class);
    }

    private static IdentityProviderSetupException error(Status status, String message) {
        return new IdentityProviderSetupException(status.getReasonPhrase().toLowerCase(Locale.ROOT).replace(' ', '_'), message, status);
    }
}
