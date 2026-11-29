package us.illimite.keycloak.idpsetup.providers.events;

import static org.junit.Assert.*;
import java.lang.reflect.*;
import java.util.*;
import org.junit.Test;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.*;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.ProviderEventListener;
import org.keycloak.timer.TimerProvider;

public class NativeProviderStartupPreservationTest {
    @Test public void installingTheV0PluginDoesNotRewriteAnExistingNativeVaultConnection() {
        var nativeProvider = new IdentityProviderModel(); nativeProvider.setProviderId("oidc");
        nativeProvider.setInternalId("existing-native-id"); nativeProvider.setAlias("existing-native");
        nativeProvider.setEnabled(true); nativeProvider.setConfig(new HashMap<>(Map.of("clientSecret", "${vault.native-owner-secret}")));
        var mutations = new ArrayList<IdentityProviderModel>();
        var storage = proxy(IdentityProviderStorageProvider.class, (p,m,a) -> switch(m.getName()) {
            case "getAllStream" -> List.of(nativeProvider).stream();
            case "update" -> {mutations.add((IdentityProviderModel)a[0]);yield null;}
            default -> null;
        });
        var realm = proxy(RealmModel.class, (p,m,a) -> "getName".equals(m.getName()) ? "existing-realm" : null);
        var realms = proxy(RealmProvider.class, (p,m,a) -> "getRealmsStream".equals(m.getName()) ? List.of(realm).stream() : null);
        var context = proxy(KeycloakContext.class, (p,m,a) -> "getRealm".equals(m.getName()) ? realm : null);
        var transaction = proxy(KeycloakTransactionManager.class, (p,m,a) -> m.getReturnType() == boolean.class ? false : null);
        var timer = proxy(TimerProvider.class, (p,m,a) -> null);
        var workers = proxy(ExecutorsProvider.class, (p,m,a) -> java.util.concurrent.ForkJoinPool.commonPool());
        var session = proxy(KeycloakSession.class, (p,m,a) -> switch(m.getName()) {
            case "realms" -> realms;
            case "identityProviders" -> storage;
            case "getContext" -> context;
            case "getTransactionManager" -> transaction;
            case "getProvider" -> a[0] == TimerProvider.class ? timer : a[0] == ExecutorsProvider.class ? workers : null;
            default -> null;
        });
        var listeners = new ArrayList<ProviderEventListener>();
        var factory = proxy(KeycloakSessionFactory.class, (p,m,a) -> switch(m.getName()) {
            case "register" -> {listeners.add((ProviderEventListener)a[0]);yield null;}
            case "create" -> session;
            default -> null;
        });
        var maintenance = new IdpSetupMaintenanceListenerFactory();
        try {
            maintenance.postInit(factory);
            for (var listener : listeners) listener.onEvent(new PostMigrationEvent(factory));
            assertTrue("Installing SSO must preserve unrelated native providers", mutations.isEmpty());
            assertTrue(nativeProvider.isEnabled());
            assertEquals("${vault.native-owner-secret}", nativeProvider.getConfig().get("clientSecret"));
        } finally { maintenance.close(); }
    }
    @SuppressWarnings("unchecked") static <T>T proxy(Class<T> type, InvocationHandler handler) {
        return (T)Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler);
    }
}
