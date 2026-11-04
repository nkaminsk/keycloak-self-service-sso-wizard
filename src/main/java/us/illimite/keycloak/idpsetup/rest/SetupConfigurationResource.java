package us.illimite.keycloak.idpsetup.rest;

import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.*;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.urls.UrlType;
import us.illimite.keycloak.idpsetup.integration.*;
import us.illimite.keycloak.idpsetup.network.OutboundNetworkPolicy;
import us.illimite.keycloak.idpsetup.profile.SetupProfileService;
import us.illimite.keycloak.idpsetup.representations.SetupProfileSettings;
import us.illimite.keycloak.idpsetup.security.*;
import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** Explicit allowlisted deployment summary and live owner configuration. Never serializes raw environment/model state. */
@Produces(MediaType.APPLICATION_JSON)
public final class SetupConfigurationResource {
    private final KeycloakSession session;
    private final Supplier<SetupLinkActor> actors;
    private final Function<Supplier<Response>,Response> responses;
    private final AdminEventBuilder audit;
    public SetupConfigurationResource(KeycloakSession session,Supplier<SetupLinkActor> actors,
            Function<Supplier<Response>,Response> responses,AdminEventBuilder audit){
        this.session=session;this.actors=actors;this.responses=responses;this.audit=audit;
    }
    @GET public Response get(){return run(()->{
        var actor=actors.get();actor.requirePlatformAdmin();
        var realm=session.getContext().getRealm();var deployment=DeploymentPolicy.fromEnvironment();
        var origins=origins(deployment.developmentMode());
        URI base=session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        String setupBase=org.keycloak.common.util.KeycloakUriBuilder.fromUri(base).path("realms/{realm}/idp-setup").build(realm.getName()).toString();
        var settings=new SetupProfileService(session,realm).settings(actor);
        var config=new DeploymentConfiguration(deployment.developmentMode(),OrganizationSupport.available(session),"https".equalsIgnoreCase(base.getScheme()),
                sharedRateKeyConfigured(System.getenv(DeploymentPolicy.RATE_LIMIT_HMAC_KEY)),secrets()!=null,new TreeSet<>(origins),
                new Rates(deployment.exchangeRateLimit(),deployment.sessionRateLimit()),OutboxPolicy.forSession(session));
        return Response.ok(new Configuration(1,org.keycloak.common.Version.VERSION,pluginVersion(),realm.getName(),setupBase,settings,
                management(deployment,origins).state(realm.getId()),config)).build();
    });}
    @PUT @Path("notification") @Consumes(MediaType.APPLICATION_JSON) public Response notification(InputStream input){return run(()->{
        actors.get().requirePlatformAdmin();
        var request=StrictSetupRequest.read(input,4096,NotificationRequest.class);
        if(request.expectedRevision()==null)throw new IllegalArgumentException("Revision required");
        var deployment=DeploymentPolicy.fromEnvironment();
        var result=management(deployment,origins(deployment.developmentMode())).change(session.getContext().getRealm().getId(),
                request.expectedId(),request.expectedRevision(),request.url());
        audit.clone(session).resource(ResourceType.REALM).operation(OperationType.UPDATE)
                .resourcePath("idp-setup-links","configuration","notification").success();
        return Response.ok(result).build();
    });}
    private RealmNotificationManagement management(DeploymentPolicy deployment,Set<String> origins){
        return new RealmNotificationManagement(session,secrets(),new OutboundNetworkPolicy(),origins,deployment.developmentMode());
    }
    private static WebhookSecrets secrets(){try{return WebhookSecrets.fromEnvironment();}catch(IllegalStateException unavailable){return null;}}
    private static Set<String> origins(boolean development){
        try{return WebhookTargets.parseApprovedOrigins(System.getenv("KC_IDP_SETUP_WEBHOOK_ORIGINS"),development);}
        catch(IllegalArgumentException unavailable){return Set.of();}
    }
    static boolean sharedRateKeyConfigured(String configured){return configured!=null&&configured.getBytes(StandardCharsets.UTF_8).length>=32;}
    private static String pluginVersion(){
        try(InputStream stream=SetupConfigurationResource.class.getResourceAsStream("/META-INF/maven/us.illimite.keycloak/keycloak-self-service-sso-wizard/pom.properties")){
            if(stream!=null){var properties=new Properties();properties.load(stream);return properties.getProperty("version","unknown");}
        }catch(java.io.IOException ignored){}
        return "unknown";
    }
    private Response run(Supplier<Response> work){return responses.apply(()->{
        try{return work.get();}
        catch(RealmNotificationManagement.StaleException stale){throw failure("stale_notification",Response.Status.PRECONDITION_FAILED);}
        catch(RealmNotificationManagement.HistoryLimitException full){throw failure("notification_history_limit",Response.Status.CONFLICT);}
        catch(RealmNotificationManagement.UnavailableException unavailable){throw failure("notification_unavailable",Response.Status.SERVICE_UNAVAILABLE);}
        catch(StrictSetupRequest.BoundedRequestException large){throw failure("request_too_large",Response.Status.REQUEST_ENTITY_TOO_LARGE);}
        catch(IllegalArgumentException invalid){throw failure("invalid_configuration_request",Response.Status.BAD_REQUEST);}
    });}
    private static IdentityProviderSetupException failure(String code,Response.Status status){
        return new IdentityProviderSetupException(code,"The configuration request could not be completed",status);
    }
    public record NotificationRequest(String expectedId,Long expectedRevision,String url) {}
    public record Configuration(int schemaVersion,String keycloakVersion,String pluginVersion,String realmName,String setupBaseUrl,
            SetupProfileSettings profileSettings,RealmNotificationManagement.State notification,DeploymentConfiguration deployment) {}
    public record DeploymentConfiguration(boolean developmentMode,boolean organizationsEnabled,boolean publicHttps,
            boolean sharedRateKeyConfigured,boolean webhookEncryptionKeyConfigured,Set<String> approvedNotificationOrigins,
            Rates rates,OutboxPolicy outbox) {}
    public record Rates(int exchangePerMinute,int sessionPerMinute) {}
}
