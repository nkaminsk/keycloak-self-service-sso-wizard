package us.illimite.keycloak.scim.providers.events;

import java.util.Map;
import org.keycloak.events.admin.*;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.AdminEventBuilder;

/** Scoped audit for connection lifecycle access removal. */
final class ProvisioningScopedEvents extends AdminEventBuilder {
    ProvisioningScopedEvents(KeycloakSession session,String connectionId) {
        this(session,seed(session.getContext().getRealm().getId(),connectionId,
                session.getContext().getConnection()==null?null:session.getContext().getConnection().getRemoteAddr()));
    }
    private ProvisioningScopedEvents(KeycloakSession session,AdminEvent event) {
        super(session.getContext().getRealm(),null,session,
                session.getContext().getConnection()==null?null:session.getContext().getConnection().getRemoteAddr(),event);
    }
    static AdminEvent seed(String realmId,String connectionId,String ip) {
        var event=new AdminEvent();event.setRealmId(realmId);
        var auth=new AuthDetails();auth.setRealmId(realmId);auth.setIpAddress(ip);event.setAuthDetails(auth);
        event.setDetails(new java.util.HashMap<>(Map.of("provisioningConnectionId",connectionId,
                "authenticationMethod","connection-management")));
        return event;
    }
    @Override public AdminEventBuilder clone(KeycloakSession session){return new ProvisioningScopedEvents(session,getEvent());}
}
