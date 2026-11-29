package us.illimite.keycloak.idpsetup.repositories.integrations;

import java.util.*;
import jakarta.persistence.EntityManager;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.models.api.WebhookDeliveryStatus;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;

/** Current-realm history and explicit organization filters, without target paths or secrets. */
public final class IntegrationInspectionRepository {
    private final EntityManager em;
    public IntegrationInspectionRepository(KeycloakSession session) { this(session.getProvider(JpaConnectionProvider.class).getEntityManager()); }
    public IntegrationInspectionRepository(EntityManager em) { this.em=java.util.Objects.requireNonNull(em); }
    public List<IntegrationEvent> list(String realmId,String organizationId,int first,int max) {
        requireScope(realmId,organizationId);return events(realmId,organizationId,first,max);
    }
    public List<IntegrationEvent> listRealm(String realmId,int first,int max) {
        requireRealm(realmId);return events(realmId,null,first,max);
    }
    private List<IntegrationEvent> events(String realmId,String organizationId,int first,int max) {
        requirePagination(first,max);
        var query=em.createQuery("select e from IntegrationEventEntity e where e.realmId=:realm"
                +(organizationId==null?"":" and e.organizationId=:org")+" order by e.occurredAt desc,e.id desc",IntegrationEventEntity.class)
                .setParameter("realm",realmId);
        if(organizationId!=null)query.setParameter("org",organizationId);
        return query.setFirstResult(first)
                .setMaxResults(Math.min(max,200)).getResultStream().map(IntegrationEventEntity::toEvent).toList();
    }
    public List<WebhookDeliveryStatus> deliveries(String realmId,String organizationId,int first,int max) {
        requireScope(realmId,organizationId);return deliveryHistory(realmId,organizationId,first,max);
    }
    public List<WebhookDeliveryStatus> realmDeliveries(String realmId,int first,int max) {
        requireRealm(realmId);return deliveryHistory(realmId,null,first,max);
    }
    private List<WebhookDeliveryStatus> deliveryHistory(String realmId,String organizationId,int first,int max) {
        requirePagination(first,max);
        var query=em.createQuery("select d,e.occurredAt from WebhookDeliveryEntity d, IntegrationEventEntity e"
                +" where d.realmId=:realm and e.realmId=:realm and d.eventId=e.id"
                +(organizationId==null?"":" and d.organizationId=:org and e.organizationId=:org")
                +" order by e.occurredAt desc,d.id desc",Object[].class).setParameter("realm",realmId);
        if(organizationId!=null)query.setParameter("org",organizationId);
        return query.setFirstResult(first).setMaxResults(Math.min(max,200)).getResultStream().map(row->{
            var d=(WebhookDeliveryEntity)row[0];
            return new WebhookDeliveryStatus(d.id,d.eventId,d.webhookId,d.state,d.attempts,d.nextAttemptAt,d.lastHttpStatus,d.organizationId,(Long)row[1]);
        }).toList();
    }
    public Map<String,Long> deliveryCounts(String realmId,String organizationId) {
        requireScope(realmId,organizationId);Map<String,Long> counts=new HashMap<>();
        em.createQuery("select d.state,count(d) from WebhookDeliveryEntity d where d.realmId=:realm and d.organizationId=:org group by d.state",Object[].class)
                .setParameter("realm",realmId).setParameter("org",organizationId).getResultList()
                .forEach(row->counts.put((String)row[0],(Long)row[1]));
        return counts;
    }
    public Map<String,Long> realmDeliveryCounts(String realmId) {
        requireRealm(realmId);Map<String,Long> counts=new HashMap<>();
        em.createQuery("select d.state,count(d) from WebhookDeliveryEntity d where d.realmId=:realm group by d.state",Object[].class)
                .setParameter("realm",realmId).getResultList().forEach(row->counts.put((String)row[0],(Long)row[1]));
        return counts;
    }
    public Long oldestOutstandingAt(String realmId,String organizationId) {
        requireScope(realmId,organizationId);
        return em.createQuery("select min(e.occurredAt) from IntegrationEventEntity e where e.realmId=:realm and e.organizationId=:org "
                        +"and exists (select d.id from WebhookDeliveryEntity d where d.eventId=e.id and d.realmId=:realm and d.organizationId=:org and d.state in ('PENDING','RETRY','LEASED'))",Long.class)
                .setParameter("realm",realmId).setParameter("org",organizationId).getSingleResult();
    }
    public Long realmOldestOutstandingAt(String realmId) {
        requireRealm(realmId);
        return em.createQuery("select min(e.occurredAt) from IntegrationEventEntity e where e.realmId=:realm "
                        +"and exists (select d.id from WebhookDeliveryEntity d where d.eventId=e.id and d.realmId=:realm and d.state in ('PENDING','RETRY','LEASED'))",Long.class)
                .setParameter("realm",realmId).getSingleResult();
    }
    public record DestinationCounts(long enabled,long total) {}
    public DestinationCounts realmDestinations(String realmId) {
        if(realmId==null||realmId.isBlank())throw new IllegalArgumentException("Realm required");
        long total=0,enabled=0;
        for(Object[] row:em.createQuery("select t.enabled,count(t) from WebhookTargetEntity t where t.realmId=:realm and t.organizationId is null group by t.enabled",Object[].class)
                .setParameter("realm",realmId).getResultList()) {
            total+=(Long)row[1];if(Boolean.TRUE.equals(row[0]))enabled+=(Long)row[1];
        }
        return new DestinationCounts(enabled,total);
    }
    private static void requireScope(String realmId,String organizationId) {
        if(realmId==null||realmId.isBlank()||organizationId==null||organizationId.isBlank())throw new IllegalArgumentException("Owner scope required");
    }
    private static void requireRealm(String realmId) {
        if(realmId==null||realmId.isBlank())throw new IllegalArgumentException("Realm required");
    }
    private static void requirePagination(int first,int max) {
        if(first<0||max<0)throw new IllegalArgumentException("Valid pagination required");
    }
}
