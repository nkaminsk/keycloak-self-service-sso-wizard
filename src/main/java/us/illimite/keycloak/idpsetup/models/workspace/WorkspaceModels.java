package us.illimite.keycloak.idpsetup.models.workspace;

import java.util.List;
import java.util.Set;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderConnectionSummary;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupLinkRepresentation;

public final class WorkspaceModels {
    private WorkspaceModels() {}

    /** A null realm set is reserved for authenticated full master administrators. */
    public record Scope(Set<String> realmIds) {
        public Scope { if (realmIds != null) realmIds = Set.copyOf(realmIds); }
    }
    public record Page<T>(List<T> items, long total, int first, int max) {}
    public record Realm(String id, String name, String displayName) {}
    public record OrganizationChoice(String id, String name) {}
    public record Organization(String id, String name, String alias, Realm realm) {}
    public record Link(IdentityProviderSetupLinkRepresentation link, Realm realm, List<Organization> organizations) {}
    public record Connection(IdentityProviderConnectionSummary connection, Realm realm,
            List<Organization> organizations, boolean organizationsEnabled) {}
    public record Activity(String id, Realm realm, Organization organization, String setupLinkId,
            String connectionId, String connectionAlias, String actorId, String eventType, String outcome,
            String errorCategory, int createdAt, List<Organization> linkOrganizations) {}
    public record Delivery(String id, String eventId, String webhookId, String state, int attempts,
            Integer lastHttpStatus, long nextAttemptAt, Long completedAt, String destinationUrl) {}
    public record ActivityDetail(Activity event, List<Delivery> deliveries, boolean deliveryCorrelationAvailable) {}
}
