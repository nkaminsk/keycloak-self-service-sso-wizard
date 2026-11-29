package us.illimite.keycloak.idpsetup.repositories.integrations;

import java.net.URI;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;

import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;
import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;

/** Short independent transactions; no EntityManager or native session crosses the network call. */
public final class OutboxStore {
    public interface Transactions { <T> T run(Function<EntityManager,T> work); }
    public record Lease(String id,String token,int attempts) {}
    public record Delivery(IntegrationEvent event,URI target,String approvedOrigin,String keyCiphertext,
                           String webhookId,String realmId,String organizationId) {}
    public record CleanupResult(int expired,int failed,int deliveriesDeleted,int eventsDeleted,int targetsDeleted) {}
    private final Transactions transactions;
    private final OutboxPolicy policy;

    public OutboxStore(Transactions transactions) { this(transactions,OutboxConfiguration.defaults()); }
    public OutboxStore(Transactions transactions,OutboxPolicy policy) { this.transactions=Objects.requireNonNull(transactions);this.policy=Objects.requireNonNull(policy); }
    public OutboxStore(EntityManagerFactory factory) { this(factory,OutboxConfiguration.defaults()); }
    public OutboxStore(EntityManagerFactory factory,OutboxPolicy policy) {
        this(new Transactions() {
            public <T> T run(Function<EntityManager,T> work) {
                try(EntityManager em=factory.createEntityManager()) {
                    em.getTransaction().begin();
                    try { T result=work.apply(em); em.getTransaction().commit(); return result; }
                    catch(RuntimeException error) { em.getTransaction().rollback(); throw error; }
                }
            }
        },policy);
    }
    public OutboxStore(KeycloakSessionFactory factory) { this(factory,OutboxConfiguration.defaults()); }
    public OutboxStore(KeycloakSessionFactory factory,OutboxPolicy policy) {
        this(new Transactions() {
            public <T> T run(Function<EntityManager,T> work) {
                return KeycloakModelUtils.runJobInTransactionWithResult(factory,
                        session -> work.apply(session.getProvider(JpaConnectionProvider.class).getEntityManager()));
            }
        },policy);
    }

    public Lease claim(String worker,long now,long leaseSeconds) {
        if(worker==null||worker.isBlank()||leaseSeconds<10||leaseSeconds>300) throw new IllegalArgumentException("Invalid lease");
        return transactions.run(em -> {
            var candidates=em.createQuery("select d.id from WebhookDeliveryEntity d where d.attempts<5 and "
                    + "((d.state in ('PENDING','RETRY') and d.nextAttemptAt<=:now) or (d.state='LEASED' and d.leaseUntil<=:now)) "
                    + "and not exists (select e.id from IntegrationEventEntity e where e.id=d.eventId and e.occurredAt<=:cutoff) "
                    + "order by d.nextAttemptAt,d.id",String.class).setParameter("now",now)
                    .setParameter("cutoff",now-policy.expirySeconds()).setMaxResults(10).getResultList();
            for(String id:candidates) {
                String token=UUID.randomUUID().toString();
                int updated=em.createQuery("update WebhookDeliveryEntity d set d.state='LEASED',d.leaseToken=:token,d.leaseUntil=:until,d.attempts=d.attempts+1 "
                        + "where d.id=:id and d.attempts<5 and ((d.state in ('PENDING','RETRY') and d.nextAttemptAt<=:now) "
                        + "or (d.state='LEASED' and d.leaseUntil<=:now)) "
                        + "and not exists (select e.id from IntegrationEventEntity e where e.id=d.eventId and e.occurredAt<=:cutoff)")
                        .setParameter("token",token).setParameter("until",now+leaseSeconds).setParameter("id",id)
                        .setParameter("now",now).setParameter("cutoff",now-policy.expirySeconds()).executeUpdate();
                if(updated==1) {
                    int attempts=em.createQuery("select d.attempts from WebhookDeliveryEntity d where d.id=:id",Integer.class)
                            .setParameter("id",id).getSingleResult();
                    return new Lease(id,token,attempts);
                }
            }
            return null;
        });
    }

    public Delivery load(Lease lease) {
        return transactions.run(em -> {
            WebhookDeliveryEntity d=em.find(WebhookDeliveryEntity.class,lease.id());
            if(d==null||!"LEASED".equals(d.state)||!lease.token().equals(d.leaseToken)) return null;
            IntegrationEventEntity e=em.find(IntegrationEventEntity.class,d.eventId);
            WebhookTargetEntity t=em.find(WebhookTargetEntity.class,d.webhookId);
            if(e==null||t==null||!t.enabled||t.organizationId!=null||!d.realmId.equals(t.realmId)
                    || !d.realmId.equals(e.realmId)||!Objects.equals(d.organizationId,e.organizationId)) return null;
            return new Delivery(e.toEvent(),URI.create(t.targetUrl),t.approvedOrigin,t.keyCiphertext,t.id,t.realmId,d.organizationId);
        });
    }

    public boolean ack(Lease lease,long now) {
        return transactions.run(em -> em.createQuery("update WebhookDeliveryEntity d set d.state='DELIVERED',d.leaseToken=null,d.nextAttemptAt=:now,d.completedAt=:now "
                + "where d.id=:id and d.state='LEASED' and d.leaseToken=:token and d.leaseUntil>:now")
                .setParameter("now",now).setParameter("id",lease.id()).setParameter("token",lease.token()).executeUpdate()==1);
    }

    public boolean fail(Lease lease,long now,Integer httpStatus) {
        if(httpStatus!=null && (httpStatus<100||httpStatus>599)) httpStatus=null;
        final Integer status=httpStatus;
        return transactions.run(em -> em.createQuery("update WebhookDeliveryEntity d set d.state=:state,d.leaseToken=null,"
                + "d.nextAttemptAt=:next,d.lastHttpStatus=:status,d.completedAt=:completed where d.id=:id and d.state='LEASED' "
                + "and d.leaseToken=:token and d.leaseUntil>:now")
                .setParameter("state",lease.attempts()>=5 ? "FAILED":"RETRY")
                .setParameter("next",now+Math.min(3600L,30L << Math.min(lease.attempts()-1,6)))
                .setParameter("completed",lease.attempts()>=5?Long.valueOf(now):null)
                .setParameter("status",status).setParameter("id",lease.id()).setParameter("token",lease.token())
                .setParameter("now",now).executeUpdate()==1);
    }

    /** Five independently committed bounded phases; repeated/concurrent sweeps recheck every predicate. */
    public CleanupResult cleanup(long now) {
        String expirable="d.state in ('PENDING','RETRY','LEASED') and (d.state<>'LEASED' or d.leaseUntil<=:now) "
                +"and exists (select e.id from IntegrationEventEntity e where e.id=d.eventId and e.occurredAt<=:cutoff)";
        int expired=cleanupDeliveries(expirable,"d.state='EXPIRED',d.leaseToken=null,d.completedAt=:now",now,now-policy.expirySeconds());
        String exhausted="d.state='LEASED' and d.attempts>=5 and d.leaseUntil<=:now";
        int failed=cleanupDeliveries(exhausted,"d.state='FAILED',d.leaseToken=null,d.completedAt=:now",now,null);
        long cutoff=now-policy.historySeconds();
        int deliveries=transactions.run(em -> {
            String where="d.state in ('DELIVERED','FAILED','EXPIRED') and d.completedAt<=:cutoff";
            var ids=em.createQuery("select d.id from WebhookDeliveryEntity d where "+where+" order by d.completedAt,d.id",String.class)
                    .setParameter("cutoff",cutoff).setMaxResults(policy.cleanupBatch()).getResultList();
            return ids.isEmpty()?0:em.createQuery("delete from WebhookDeliveryEntity d where d.id in :ids and "+where)
                    .setParameter("ids",ids).setParameter("cutoff",cutoff).executeUpdate();
        });
        int events=transactions.run(em -> {
            String where="e.occurredAt<=:cutoff and not exists (select d.id from WebhookDeliveryEntity d where d.eventId=e.id)";
            var ids=em.createQuery("select e.id from IntegrationEventEntity e where "+where+" order by e.occurredAt,e.id",String.class)
                    .setParameter("cutoff",cutoff).setMaxResults(policy.cleanupBatch()).getResultList();
            return ids.isEmpty()?0:em.createQuery("delete from IntegrationEventEntity e where e.id in :ids and "+where)
                    .setParameter("ids",ids).setParameter("cutoff",cutoff).executeUpdate();
        });
        int targets=transactions.run(em -> {
            String where="t.enabled=false and t.disabledAt<=:cutoff and not exists (select d.id from WebhookDeliveryEntity d where d.webhookId=t.id)";
            var ids=em.createQuery("select t.id from WebhookTargetEntity t where "+where+" order by t.disabledAt,t.id",String.class)
                    .setParameter("cutoff",cutoff).setMaxResults(policy.cleanupBatch()).getResultList();
            return ids.isEmpty()?0:em.createQuery("delete from WebhookTargetEntity t where t.id in :ids and "+where)
                    .setParameter("ids",ids).setParameter("cutoff",cutoff).executeUpdate();
        });
        return new CleanupResult(expired,failed,deliveries,events,targets);
    }
    private int cleanupDeliveries(String where,String assignment,long now,Long cutoff) {
        return transactions.run(em -> {
            var select=em.createQuery("select d.id from WebhookDeliveryEntity d where "+where+" order by d.nextAttemptAt,d.id",String.class)
                    .setParameter("now",now).setMaxResults(policy.cleanupBatch());
            if(cutoff!=null)select.setParameter("cutoff",cutoff);
            var ids=select.getResultList();if(ids.isEmpty())return 0;
            var update=em.createQuery("update WebhookDeliveryEntity d set "+assignment+" where d.id in :ids and "+where)
                    .setParameter("now",now).setParameter("ids",ids);
            if(cutoff!=null)update.setParameter("cutoff",cutoff);
            return update.executeUpdate();
        });
    }
}
