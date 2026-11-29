package us.illimite.keycloak.idpsetup.services.integrations;

import java.time.Instant;
import java.util.List;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.KeycloakSession;
import org.keycloak.organization.OrganizationProvider;

import us.illimite.keycloak.idpsetup.models.api.OutboxSnapshot;
import us.illimite.keycloak.idpsetup.models.api.WebhookDeliveryStatus;
import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.repositories.integrations.IntegrationInspectionRepository;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

/** Platform-owner realm inspection; organization filters also recheck the enabled organization. */
public final class SetupIntegrationService {
    private final KeycloakSession session;
    private final String organizationId;
    private final boolean realmHistory;
    public SetupIntegrationService(KeycloakSession session) {
        this.session=session;this.organizationId=null;this.realmHistory=true;
    }
    public SetupIntegrationService(KeycloakSession session,String organizationId) {
        this.session=session;this.organizationId=organizationId;this.realmHistory=false;
    }
    public List<IntegrationEvent> events(SetupLinkActor actor,int first,int max) {
        authorize(actor);var repository=new IntegrationInspectionRepository(session);
        return realmHistory?repository.listRealm(realm(),first,max):repository.list(realm(),organizationId,first,max);
    }
    public List<WebhookDeliveryStatus> deliveries(SetupLinkActor actor,int first,int max) {
        authorize(actor);var repository=new IntegrationInspectionRepository(session);
        return realmHistory?repository.realmDeliveries(realm(),first,max):repository.deliveries(realm(),organizationId,first,max);
    }
    public OutboxSnapshot outbox(SetupLinkActor actor) {
        authorize(actor);var diagnostics=new OutboxDiagnostics(session);long now=Instant.now().getEpochSecond();
        return realmHistory?diagnostics.inspectRealm(realm(),now):diagnostics.inspect(realm(),organizationId,now);
    }
    private void authorize(SetupLinkActor actor) {
        actor.requirePlatformAdmin();
        if(realmHistory)return;
        if(organizationId==null||organizationId.isBlank())throw new IllegalArgumentException("Organization required");
        var provider=session.getProvider(OrganizationProvider.class);
        var org=provider==null?null:provider.getById(organizationId);
        if(org==null||!org.isEnabled())throw new IdentityProviderSetupException("organization_unavailable",
                "The integration request could not be completed",Response.Status.NOT_FOUND);
    }
    private String realm(){return session.getContext().getRealm().getId();}
}
