package us.illimite.keycloak.idpsetup.integration;

import static org.junit.Assert.*;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.timer.ScheduledTask;
import org.keycloak.timer.TimerProvider;
import us.illimite.keycloak.idpsetup.maintenance.IdpSetupMaintenanceListenerFactory;

public class OutboxMaintenanceTest {
    @Test public void productionFactoryAlwaysSchedulesCleanupWithoutDispatchKeyOrOrigins() {
        // This is intentionally an assertion, never an Assume/skip: the fixture must exercise no-key startup.
        assertNull(System.getenv("KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY"));
        assertNull(System.getenv("KC_IDP_SETUP_WEBHOOK_ORIGINS"));
        Map<String,ScheduledTask> tasks=new HashMap<>();
        TimerProvider timer=proxy(TimerProvider.class,(p,m,a)->{
            if(m.getName().equals("scheduleTask")){tasks.put((String)a[2],(ScheduledTask)a[0]);return null;}
            throw new AssertionError(m.getName());
        });
        KeycloakSession session=proxy(KeycloakSession.class,(p,m,a)->switch(m.getName()) {
            case "getProvider" -> timer;case "close" -> null;default -> throw new AssertionError(m.getName());
        });
        KeycloakSessionFactory factory=proxy(KeycloakSessionFactory.class,(p,m,a)->switch(m.getName()) {
            case "register" -> null;case "create" -> session;default -> throw new AssertionError(m.getName());
        });
        var maintenance=new IdpSetupMaintenanceListenerFactory();
        maintenance.postInit(factory);
        assertTrue(tasks.get("idp-setup-outbox-cleanup") instanceof OutboxCleanupTask);
        assertFalse(tasks.containsKey("idp-setup-webhook-outbox"));
        maintenance.close();
    }
    @SuppressWarnings("unchecked") private static <T>T proxy(Class<T> type,java.lang.reflect.InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},handler);
    }
}
