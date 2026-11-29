package us.illimite.keycloak.idpsetup.repositories.integrations;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.timer.ScheduledTask;
import org.keycloak.timer.TimerProvider;

import us.illimite.keycloak.idpsetup.jobs.OutboxCleanupTask;
import us.illimite.keycloak.idpsetup.providers.events.IdpSetupMaintenanceListenerFactory;

public class OutboxMaintenanceTest {
    @Test public void productionFactoryAlwaysSchedulesCleanupWithoutDispatchKeyOrOrigins() {
        // This is intentionally an assertion, never an Assume/skip: the fixture must exercise no-key startup.
        assertNull(System.getenv("KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY"));
        assertNull(System.getenv("KC_IDP_SETUP_WEBHOOK_ORIGINS"));
        Map<String,ScheduledTask> tasks=new HashMap<>();
        var background = new HashMap<String,Long>();
        var workers = proxy(ExecutorsProvider.class, (p,m,a) -> java.util.concurrent.ForkJoinPool.commonPool());
        TimerProvider timer=proxy(TimerProvider.class,(p,m,a)->{
            if (m.getName().equals("schedule")) {
                assertTrue(a[0] instanceof Runnable);
                background.put((String)a[2], (Long)a[1]);
                return null;
            }
            if(m.getName().equals("scheduleTask")){tasks.put((String)a[2],(ScheduledTask)a[0]);return null;}
            throw new AssertionError(m.getName());
        });
        KeycloakSession session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
            case "getProvider" -> a[0] == TimerProvider.class ? timer : a[0] == ExecutorsProvider.class ? workers : null;
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
        KeycloakSessionFactory factory=proxy(KeycloakSessionFactory.class,(p,m,a)->switch(m.getName()) {
            case "register" -> null;case "create" -> session;default -> throw new AssertionError(m.getName());
        });
        var maintenance=new IdpSetupMaintenanceListenerFactory();
        maintenance.postInit(factory);
        assertEquals(Map.of("idp-setup-link-cleanup", 300_000L, "idp-setup-activation-reconciliation", 300_000L), background);
        assertTrue(tasks.get("idp-setup-outbox-cleanup") instanceof OutboxCleanupTask);
        assertFalse(tasks.containsKey("idp-setup-webhook-outbox"));
        maintenance.close();
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
}
