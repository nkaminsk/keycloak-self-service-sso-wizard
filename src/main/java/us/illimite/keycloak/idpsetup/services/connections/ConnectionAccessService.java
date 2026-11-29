package us.illimite.keycloak.idpsetup.services.connections;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelException;
import org.keycloak.models.OrganizationModel;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.security.OrganizationSupport;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.security.SetupLinkAuthorization;
import us.illimite.keycloak.scim.config.ProvisioningFeature;
import us.illimite.keycloak.scim.services.ConnectionProvisioning;

/** Resolves the organizations and actions visible to the issuer of a setup link. */
public final class ConnectionAccessService {
    private final KeycloakSession session;
    private final DeploymentPolicy deploymentPolicy;

    public ConnectionAccessService(KeycloakSession session, DeploymentPolicy deploymentPolicy) {
        this.session = session;
        this.deploymentPolicy = deploymentPolicy;
    }

    public IdentityProviderConnectionSummary summary(IdentityProviderModel provider,
            SetupLinkActor actor, Set<String> visibleOrganizationIds) {
        Set<String> organizationIds = organizationIds(provider);
        boolean shared = organizationIds.size() > 1;
        boolean allScopesManaged = canManage(provider, actor);
        boolean updateAuthority = allScopesManaged && canUpdate(provider, actor);
        boolean updateAllowed = updateAuthority && (!organizationIds.isEmpty()
                || SetupLinkAuthorization.permitsRealmWide(deploymentPolicy, actor));
        var provisioning = provisioningStatus(ProvisioningFeature.available(session),
                () -> new ConnectionProvisioning(session)
                        .statusForProvider(provider.getInternalId()));
        boolean provisioned = provisioning.map(status -> !"DISABLED".equals(status.state())).orElse(false);
        return new IdentityProviderConnectionSummary(provider.getInternalId(), provider.getAlias(),
                provider.getDisplayName(), provider.getProviderId(),
                organizationIds.stream().filter(id -> visibleOrganizationIds == null || visibleOrganizationIds.contains(id))
                        .sorted().toList(),
                shared, updateAllowed, provider.isEnabled(), updateAuthority && provider.isEnabled() && !provisioned,
                provisioning.map(ConnectionProvisioning.Status::connectionId).orElse(null),
                provisioning.map(ConnectionProvisioning.Status::state).orElse(null),
                provisioning.map(ConnectionProvisioning.Status::tokenExpiresAt).orElse(null));
    }

    /** Native IdP administrators may update any connection; organization issuers only setup-established ones. */
    public static boolean canUpdate(IdentityProviderModel provider, SetupLinkActor actor) {
        return actor.identityProviderManager() || (provider.getConfig() != null
                && "true".equals(provider.getConfig().get(IdentityProviderSetupLink.DELEGATED_UPDATES_CONFIG_KEY)));
    }

    public static void requireUpdateAuthority(IdentityProviderModel provider, SetupLinkActor actor) {
        if (!canUpdate(provider, actor)) {
            throw new SetupLinkActor.AccessDeniedException(
                    "Updating a natively administered connection requires identity-provider administration");
        }
    }

    public List<OrganizationModel> requireOrganizations(Set<String> ids) {
        return ids.stream().sorted().map(id -> {
            OrganizationModel organization = requireOrganization(id);
            if (!organization.isEnabled()) throw new IdentityProviderSetupException("bad_request", "Organization is disabled", Status.BAD_REQUEST);
            return organization;
        }).toList();
    }

    static Optional<ConnectionProvisioning.Status> provisioningStatus(
            boolean featureEnabled,
            Supplier<Optional<ConnectionProvisioning.Status>> lookup) {
        return featureEnabled ? lookup.get() : Optional.empty();
    }

    public boolean canManage(IdentityProviderModel provider, SetupLinkActor actor) {
        Set<String> ids = organizationIds(provider);
        if (ids.isEmpty()) return actor.platformAdmin();
        return ids.stream().allMatch(id -> {
            OrganizationModel organization = findOrganization(id);
            return organization != null && actor.canManage(organization);
        });
    }

    public static Set<String> organizationIds(IdentityProviderModel provider) {
        return provider.getOrganizationIds() == null ? Set.of() : provider.getOrganizationIds();
    }

    public OrganizationModel requireOrganization(String organizationId) {
        if (!OrganizationSupport.available(session))
            throw new IdentityProviderSetupException("bad_request", "Organizations are not enabled in this realm", Status.BAD_REQUEST);
        OrganizationModel organization = findOrganization(organizationId);
        if (organization == null) {
            throw new IdentityProviderSetupException("bad_request", "Organization not found in realm", Status.BAD_REQUEST);
        }
        return organization;
    }

    public OrganizationModel findOrganization(String organizationId) {
        if (organizationId == null || !OrganizationSupport.available(session)) return null;
        try {
            return session.getProvider(OrganizationProvider.class).getById(organizationId);
        } catch (ModelException wrongRealm) {
            return null;
        }
    }
}
