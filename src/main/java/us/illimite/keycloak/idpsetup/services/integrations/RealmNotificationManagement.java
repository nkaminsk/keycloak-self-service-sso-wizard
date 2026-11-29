package us.illimite.keycloak.idpsetup.services.integrations;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.models.api.RealmNotificationState;
import us.illimite.keycloak.idpsetup.models.api.SavedRealmNotification;
import us.illimite.keycloak.idpsetup.models.db.RealmNotificationEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.repositories.integrations.RealmNotificationRepository;
import us.illimite.keycloak.idpsetup.security.WebhookSecrets;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** One optional realm destination. Every mutation serializes on the existing native realm row. */
public final class RealmNotificationManagement {
    public static final class StaleException extends IllegalStateException {}
    public static final class HistoryLimitException extends IllegalStateException {}
    public static final class UnavailableException extends IllegalStateException {}
    private final RealmNotificationRepository repository;
    private final WebhookSecrets secrets;
    private final OutboundNetworkPolicy network;
    private final Set<String> origins;
    private final boolean development;
    private final OutboxPolicy policy;
    public RealmNotificationManagement(KeycloakSession session,WebhookSecrets secrets,OutboundNetworkPolicy network,
            Set<String> origins,boolean development){
        this(new RealmNotificationRepository(session),secrets,network,origins,development,OutboxConfiguration.forSession(session));
    }
    public RealmNotificationManagement(RealmNotificationRepository repository,WebhookSecrets secrets,OutboundNetworkPolicy network,
            Set<String> origins,boolean development,OutboxPolicy policy){
        this.repository=Objects.requireNonNull(repository);this.secrets=secrets;this.network=Objects.requireNonNull(network);
        this.origins=Set.copyOf(origins);this.development=development;this.policy=Objects.requireNonNull(policy);
    }
    public RealmNotificationState state(String realm){
        repository.lockRealm(realm);var control=repository.control(realm);return view(control,repository.target(realm,control));
    }
    public SavedRealmNotification change(String realm,String expectedId,long expectedRevision,String url){
        if(expectedRevision<0||expectedId!=null&&(expectedId.isBlank()||expectedId.length()>36))throw new IllegalArgumentException("Invalid notification version");
        repository.lockRealm(realm);var control=repository.control(realm);var old=repository.target(realm,control);
        long revision=control==null?0:control.revision;
        String currentId=control==null?null:control.targetId;
        if(!Objects.equals(expectedId,currentId)||expectedRevision!=revision)throw new StaleException();
        URI validated=null;
        if(url!=null){
            if(!available())throw new UnavailableException();
            validated=WebhookTargets.requireApproved(URI.create(url),origins,development);
            network.validateHttpsEndpoint(validated.toASCIIString());
            if(old!=null&&old.enabled&&URI.create(old.targetUrl).normalize().equals(validated)){
                old.targetUrl=validated.toASCIIString();
                return new SavedRealmNotification(view(control,old),null);
            }
            var retained=repository.retainedTargets(realm,policy.totalTargetLimit()+1);
            if(retained.size()>=policy.totalTargetLimit())throw new HistoryLimitException();
        } else if(currentId==null) return new SavedRealmNotification(view(control,null),null);
        if(control==null){control=new RealmNotificationEntity();control.realmId=realm;repository.insert(control);}
        if(old!=null){old.enabled=false;old.disabledAt=Instant.now().getEpochSecond();old.revision++;}
        control.revision=Math.addExact(revision,1);control.targetId=null;
        if(validated==null)return new SavedRealmNotification(view(control,null),null);
        var next=new WebhookTargetEntity();next.id=UUID.randomUUID().toString();next.realmId=realm;
        next.targetUrl=validated.toASCIIString();next.approvedOrigin=WebhookTargets.origin(validated);next.enabled=true;next.revision=control.revision;
        byte[] secret=secrets.generate();
        try {
            next.keyCiphertext=secrets.encryptRealm(realm,next.id,secret);repository.insert(next);control.targetId=next.id;
            return new SavedRealmNotification(view(control,next),Base64.getEncoder().encodeToString(secret));
        } finally {Arrays.fill(secret,(byte)0);}
    }
    private boolean available(){return secrets!=null&&!origins.isEmpty();}
    private RealmNotificationState view(RealmNotificationEntity control,WebhookTargetEntity target){
        return new RealmNotificationState(target!=null&&target.enabled,control==null?null:control.targetId,control==null?0:control.revision,
                target==null?null:target.targetUrl,available());
    }
}
