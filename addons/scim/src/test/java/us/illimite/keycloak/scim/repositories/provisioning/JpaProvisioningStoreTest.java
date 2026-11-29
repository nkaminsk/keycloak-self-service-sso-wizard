package us.illimite.keycloak.scim.repositories.provisioning;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;
import jakarta.persistence.*;
import org.junit.Test;

import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;

/** A managed JPA row may have been loaded before a different transaction changed it. */
public class JpaProvisioningStoreTest {
    final ProvisioningScope scope=new ProvisioningScope("realm","org","connection");

    @Test public void lockedResourceLookupsRefreshManagedStateBeforeReturningIt() {
        var resource=new ProvisionedResourceEntity();resource.id="resource";resource.realmId="realm";resource.connectionId="connection";resource.kind="USER";resource.externalIdHash="hash";resource.active=true;
        List<Object> refreshed=new ArrayList<>();
        EntityManager em=entityManager(resource,refreshed);
        var store=new JpaProvisioningStore(em);
        assertFalse(store.lockResource(scope,"resource").active);
        resource.active=true;
        assertFalse(store.findExternal(scope,"USER","hash").active);
        assertEquals(List.of(resource,resource),refreshed);
    }

    @Test public void quotaReadsCurrentRevocationEvenWhenAnOlderCredentialIsManaged() {
        try (var factory = ProvisioningAdmissionConcurrencyTest.database(); var reader = factory.createEntityManager()) {
            var credential = ProvisioningAdmissionConcurrencyTest.tx(factory,
                    em -> ProvisioningAdmissionTest.service(em).issue(scope, 2000));
            reader.getTransaction().begin();
            var previous = reader.find(ProvisioningCredentialEntity.class, credential.id());
            assertFalse(previous.revoked);

            ProvisioningAdmissionConcurrencyTest.tx(factory, em -> {
                ProvisioningAdmissionTest.service(em).revoke(scope, credential.id());
                return null;
            });

            var store = new JpaProvisioningStore(reader);
            assertNotNull(store.lockConnection(scope));
            assertEquals(List.of(new ProvisioningStore.CredentialUsage(credential.id(), 2000, true)),
                    store.credentialUsage(scope, 3));
            assertFalse("Quota accounting does not mutate the previously managed entity", previous.revoked);
            reader.getTransaction().commit();
        }
    }

    @Test public void retainedDisabledHistoryDoesNotReserveAnAccount() {
        ProvisioningAdmissionTest.database(em -> {
            var store = new JpaProvisioningStore(em);
            for (String state : List.of("DISABLED", "DRAFT", "ACTIVE", "RECOVERY_REQUIRED")) {
                var connection = new ProvisioningConnectionEntity();
                connection.id = state;
                connection.realmId = "realm";
                connection.organizationId = "org";
                connection.clientBindingHash = "binding-" + state;
                connection.state = state;
                em.persist(connection);
                persistUserBinding(em, state, "shared-user");
            }
            persistUserBinding(em, "DISABLED", "retired-user");
            em.flush();

            assertEquals(0L, store.otherUserBindings(scope, "retired-user"));
            assertEquals(3L, store.otherUserBindings(scope, "shared-user"));
        });
    }

    private static void persistUserBinding(EntityManager em, String connectionId, String nativeId) {
        var row = new ProvisionedResourceEntity();
        row.id = connectionId + "-" + nativeId;
        row.realmId = "realm";
        row.connectionId = connectionId;
        row.kind = "USER";
        row.nativeId = nativeId;
        row.externalIdHash = nativeId;
        em.persist(row);
    }

    private static EntityManager entityManager(ProvisionedResourceEntity resource,List<Object> refreshed) {
        return proxy(EntityManager.class,(method,args)->switch(method){
            case "createQuery"->{
                final Object[] query=new Object[1];
                query[0]=proxy(TypedQuery.class,(name,values)->switch(name){
                    case "setParameter","setLockMode"->query[0];
                    case "getResultStream"->java.util.stream.Stream.of(resource);
                    default->null;
                });
                yield query[0];
            }
            case "refresh"->{refreshed.add(args[0]);resource.active=false;yield null;}
            default->null;
        });
    }
    private interface Handler {Object call(String method,Object[] args);}
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type,Handler handler){
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(self,method,args)->handler.call(method.getName(),args==null?new Object[0]:args));
    }
}
