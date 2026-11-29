package us.illimite.keycloak.scim.actions;

import java.time.Clock;
import java.util.*;
import org.keycloak.models.*;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.urls.*;
import org.keycloak.services.Urls;
import org.keycloak.scim.protocol.response.ErrorResponse;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;

import us.illimite.keycloak.scim.config.ProvisioningPolicy;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningScopes;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.providers.events.ScimNativeEvents;
import us.illimite.keycloak.scim.providers.events.ScopedScimAdminEvents;
import us.illimite.keycloak.scim.repositories.provisioning.JpaProvisioningStore;
import us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningStore;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;
import us.illimite.keycloak.scim.security.ProvisioningOAuthBindingService;
import us.illimite.keycloak.scim.services.ProvisioningService;

/** Fresh request authentication, using native verified bearer authentication or hashed p1 compatibility credentials. */
public final class OrgScimAuthentication {
    private OrgScimAuthentication(){}
    public record Authorized(ProvisioningScope scope,ProvisioningConnectionEntity connection,ProvisioningStore store,ProvisioningNativeAccess nativeAccess,ProvisioningService lifecycle,ScopedScimAdminEvents events){}
    public static Authorized authenticate(KeycloakSession session,String connectionId,boolean discoveryOnly){
        return authenticate(session,connectionId,discoveryOnly,()->admit(session));
    }
    private static void admit(KeycloakSession session){
        if(!new us.illimite.keycloak.scim.security.ScimRateLimiter(session,"provisioning-scim",ProvisioningPolicy.forSession(session).scimRateLimit())
                .tryAcquire(session.getContext().getRealm().getId(),org.keycloak.common.util.Time.currentTime()))
            throw new WebApplicationException(Response.status(429).type("application/scim+json").header("Retry-After","60")
                .header("Cache-Control","no-store").header("X-Content-Type-Options","nosniff")
                .entity(new ErrorResponse("Too many requests",429)).build());
    }
    static Authorized authenticate(KeycloakSession session,String connectionId,boolean discoveryOnly,Runnable admission){
        admission.run();
        try{
            var context=session.getContext();
            var realm=context.getRealm();
            var request=context.getHttpRequest();
            String verb=ProvisioningScopes.operation(request.getHttpMethod(),request.getUri()==null?null:request.getUri().getPath());
            var mode = JpaProvisioningStore.directoryLock("GET".equals(verb));
            var store = new JpaProvisioningStore(session, mode, ScimNativeEvents.forSession(session));
            var probe=new KeycloakProvisioningNativeAccess(session,null,mode,context.getPermissions());
            String authorization=session.getContext().getRequestHeaders().getHeaderString("Authorization");
            if(authorization==null||!authorization.regionMatches(true,0,"Bearer ",0,7))throw denied();
            String bearer=authorization.substring(7);ProvisioningScope scope;String clientId=null,userId=null,method;
            if(bearer.startsWith("p1.")){
                scope=new ProvisioningCredentialService(store,probe,Clock.systemUTC(),ProvisioningPolicy.forSession(session)).authenticate(realm.getId(),bearer);method="static-bearer";
            }else{
                AuthResult auth=new AppAuthManager.BearerTokenAuthenticator(session).authenticate();if(auth==null||auth.client()==null)throw denied();
                var service=session.users().getServiceAccount(auth.client());String issuer=Urls.realmIssuer(session.getContext().getUri(UrlType.FRONTEND).getBaseUri(),realm.getName());
                verifyPrincipal(auth,service,issuer,audience(session,connectionId));clientId=auth.client().getId();userId=auth.user().getId();method="oauth-service-account";
                var row=store.clientConnection(realm.getId(),clientId);
                if(discoveryOnly&&row!=null&&"DRAFT".equals(row.state)&&ProvisioningOAuthBindingService.bindingHash(realm.getId(),clientId).equals(row.clientBindingHash))scope=row.scope();
                else scope=new ProvisioningOAuthBindingService(store,probe).resolveActive(realm.getId(),clientId);
            }
            if(!Objects.equals(connectionId,scope.connectionId())||!realm.getId().equals(scope.realmId()))throw denied();
            var current=store.lockConnection(scope);if(current==null||!Objects.equals(scope.organizationId(),current.organizationId)||!("ACTIVE".equals(current.state)||(discoveryOnly&&"DRAFT".equals(current.state))))throw denied();
            if(!probe.bindingPresent(current)){
                current.state="RECOVERY_REQUIRED";current.stateChangedAt=java.time.Instant.now().getEpochSecond();store.flush();throw denied();
            }
            probe.requireOrganization(scope);
            var events=new ScopedScimAdminEvents(session,connectionId,method,clientId,userId);var nativeAccess=new KeycloakProvisioningNativeAccess(session,events,mode,context.getPermissions());
            return new Authorized(scope,current,store,nativeAccess,new ProvisioningService(store,nativeAccess),events);
        }catch(ProvisioningException|org.keycloak.scim.protocol.ForbiddenException denied){throw denied();}
    }
    public static String audience(KeycloakSession session,String connectionId){return Urls.realmBase(session.getContext().getUri(UrlType.FRONTEND).getBaseUri()).path("{realm}/scim-provisioning/connections/{connection}/scim/v2").build(session.getContext().getRealm().getName(),connectionId).toString();}
    static void verifyPrincipal(AuthResult auth,UserModel service,String issuer,String audience){
        if(auth==null||auth.client()==null||auth.user()==null||auth.token()==null||service==null)throw denied();
        var client=auth.client();var user=auth.user();
        if(!client.isEnabled()||client.isPublicClient()||!client.isServiceAccountsEnabled()||!user.isEnabled()||!service.isEnabled()
            ||!service.getId().equals(user.getId())||!client.getId().equals(user.getServiceAccountClientLink())
            ||!Objects.equals(issuer,auth.token().getIssuer())||!auth.token().hasAudience(audience))throw denied();
    }
    private static WebApplicationException denied(){return new WebApplicationException(Response.status(401).type("application/scim+json").header("Cache-Control","no-store").header("X-Content-Type-Options","nosniff").header("WWW-Authenticate","Bearer").entity(new ErrorResponse("Unauthorized",401)).build());}
}
