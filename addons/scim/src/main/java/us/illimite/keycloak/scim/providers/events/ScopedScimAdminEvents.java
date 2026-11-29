package us.illimite.keycloak.scim.providers.events;

import org.keycloak.models.KeycloakSession;
import org.keycloak.events.admin.*;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import java.util.Map;

/** Audit-only principal. Never installs a permission object or impersonates a realm administrator. */
public final class ScopedScimAdminEvents extends AdminEventBuilder {
    private java.util.function.BooleanSupplier userWriteComplete=()->true;
    public void userWriteComplete(java.util.function.BooleanSupplier complete){userWriteComplete=complete;}
    @Override public void success(){if(userWriteComplete.getAsBoolean())super.success();}
    public ScopedScimAdminEvents(KeycloakSession session,String connectionId,String method,String clientId,String userId){this(session,seed(session,connectionId,method,clientId,userId));}
    private ScopedScimAdminEvents(KeycloakSession session,AdminEvent event){super(session.getContext().getRealm(),null,session,session.getContext().getConnection().getRemoteAddr(),event);}
    private static AdminEvent seed(KeycloakSession session,String connectionId,String method,String clientId,String userId){var event=new AdminEvent();event.setRealmId(session.getContext().getRealm().getId());var auth=new AuthDetails();auth.setRealmId(event.getRealmId());auth.setClientId(clientId);auth.setUserId(userId);auth.setIpAddress(session.getContext().getConnection().getRemoteAddr());event.setAuthDetails(auth);event.setDetails(new java.util.HashMap<>(Map.of("provisioningConnectionId",connectionId,"authenticationMethod",method)));return event;}
    @Override public AdminEventBuilder clone(KeycloakSession session){return new ScopedScimAdminEvents(session,getEvent());}
}
