package us.illimite.keycloak.idpsetup.repositories.connections;

import static org.junit.Assert.*;
import java.lang.reflect.*;
import java.util.*;
import jakarta.persistence.*;
import org.junit.Test;
import org.keycloak.models.jpa.entities.IdentityProviderEntity;
import org.keycloak.models.jpa.entities.IdentityProviderMapperEntity;

public class NativeIdentityProviderRepositoryTest {
    @Test public void targetAndExactRealmAliasMappersAreLockedAndRefreshedBeforeUse() {
        var target = new IdentityProviderEntity(); target.setRealmId("realm"); target.setAlias("live");
        var mapper = new IdentityProviderMapperEntity();
        var events = new ArrayList<String>(); var params = new HashMap<String, Object>();
        @SuppressWarnings("unchecked") TypedQuery<IdentityProviderMapperEntity> query = proxy(TypedQuery.class, (p, m, a) -> switch (m.getName()) {
            case "setParameter" -> { params.put((String) a[0], a[1]); yield p; }
            case "setLockMode" -> { assertEquals(LockModeType.PESSIMISTIC_WRITE, a[0]); events.add("lock-mappers"); yield p; }
            case "getResultList" -> List.of(mapper);
            default -> throw new AssertionError(m.getName());
        });
        EntityManager em = proxy(EntityManager.class, (p, m, a) -> switch (m.getName()) {
            case "find" -> { assertEquals("target", a[1]); assertEquals(LockModeType.PESSIMISTIC_WRITE, a[2]); events.add("lock-target"); yield target; }
            case "refresh" -> { assertEquals(LockModeType.PESSIMISTIC_WRITE, a[1]); events.add(a[0] == target ? "refresh-target" : "refresh-mapper"); yield null; }
            case "createQuery" -> {
                assertTrue(((String) a[0]).contains("m.realmId=:realm"));
                assertTrue(((String) a[0]).contains("m.identityProviderAlias=:alias")); yield query;
            }
            default -> throw new AssertionError(m.getName());
        });
        assertTrue(new NativeIdentityProviderRepository(em).lockTarget("realm", "target"));
        assertEquals(Map.of("realm", "realm", "alias", "live"), params);
        assertEquals(List.of("lock-target", "refresh-target", "lock-mappers", "refresh-mapper"), events);
    }
    @Test public void missingOrForeignTargetCannotLockMappers() {
        var foreign = new IdentityProviderEntity(); foreign.setRealmId("other");
        for (var found : Arrays.asList(null, foreign)) {
            EntityManager em = proxy(EntityManager.class, (p, m, a) -> {
                if (m.getName().equals("find")) return found;
                throw new AssertionError("Foreign target reached " + m.getName());
            });
            assertFalse(new NativeIdentityProviderRepository(em).lockTarget("realm", "target"));
        }
    }
    @SuppressWarnings("unchecked") private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class[]{type}, handler);
    }
}
