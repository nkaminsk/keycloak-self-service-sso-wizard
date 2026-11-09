package us.illimite.keycloak.scim.provisioning;

import java.lang.reflect.Proxy;
import java.util.*;
import jakarta.persistence.*;
import org.junit.Test;
import static org.junit.Assert.*;

/** A managed JPA row may have been loaded before a different transaction changed it. */
public class JpaProvisioningStoreTest {
    final ProvisioningScope scope=new ProvisioningScope("realm","org","connection");

    @Test public void everyLockedLookupRefreshesManagedStateBeforeReturningIt() {
        var connection=new ProvisioningConnectionEntity();connection.organizationId="org";connection.id="connection";connection.realmId="realm";connection.state="ACTIVE";connection.clientId="client";
        var resource=new ProvisionedResourceEntity();resource.id="resource";resource.realmId="realm";resource.connectionId="connection";resource.kind="USER";resource.externalIdHash="hash";resource.active=true;
        List<Object> refreshed=new ArrayList<>();
        EntityManager em=entityManager(connection,resource,refreshed);
        var store=new JpaProvisioningStore(em);
        assertEquals("DISABLED",store.lockConnection(scope).state);
        assertFalse(store.lockResource(scope,"resource").active);
        resource.active=true;
        assertFalse(store.findExternal(scope,"USER","hash").active);
        connection.state="ACTIVE";
        assertEquals("DISABLED",store.clientConnection("realm","client").state);
        assertEquals(List.of(connection,resource,resource,connection),refreshed);
    }

    private static EntityManager entityManager(ProvisioningConnectionEntity connection,ProvisionedResourceEntity resource,List<Object> refreshed) {
        return proxy(EntityManager.class,(method,args)->switch(method){
            case "createQuery"->{
                Object row=args[1]==ProvisioningConnectionEntity.class?connection:resource;
                final Object[] query=new Object[1];
                query[0]=proxy(TypedQuery.class,(name,values)->switch(name){
                    case "setParameter","setLockMode"->query[0];
                    case "getResultStream"->java.util.stream.Stream.of(row);
                    default->null;
                });
                yield query[0];
            }
            case "refresh"->{refreshed.add(args[0]);if(args[0]==connection)connection.state="DISABLED";else resource.active=false;yield null;}
            default->null;
        });
    }
    private interface Handler {Object call(String method,Object[] args);}
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type,Handler handler){
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(self,method,args)->handler.call(method.getName(),args==null?new Object[0]:args));
    }
}
