package us.illimite.keycloak.idpsetup.security;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.service.IdentityProviderSetupException;

/** Recipients behind one NAT each get their own setup budget; one address still has an aggregate ceiling. */
public class SessionRateBudgetTest {
    private final Map<String, Integer> counts = new HashMap<>();
    private final SessionRateBudget.Limiter limiter =
            (category, limit) -> counts.merge(category, 1, Integer::sum) <= limit;
    private final SessionRateBudget budget = new SessionRateBudget(limiter, limiter, 5, 2);

    @Test
    public void twoSetupsFromTheSameAddressHaveIndependentBudgets() {
        for (int i = 0; i < 2; i++) {
            budget.requireAddress(); budget.requireSession("invitation-a");
            budget.requireAddress(); budget.requireSession("invitation-b");
        }
        assertEquals("rate_limit_exceeded", assertThrows(IdentityProviderSetupException.class,
                () -> budget.requireSession("invitation-a")).getError());
    }

    @Test
    public void addressCeilingStillBoundsEveryRequestFromThatAddress() {
        for (int i = 0; i < 5; i++) budget.requireAddress();
        var limited = assertThrows(IdentityProviderSetupException.class, budget::requireAddress);
        assertEquals("rate_limit_exceeded", limited.getError());
        assertEquals(429, limited.getStatus().getStatusCode());
    }

    @Test
    public void authenticatedSetupKeepsItsBudgetWhenTheSourceAddressChanges() {
        var buckets = new HashMap<String, Integer>();
        var firstAddress = realBudget(buckets, "203.0.113.10", "realm");
        var secondAddress = realBudget(buckets, "203.0.113.11", "realm");
        firstAddress.requireAddress(); firstAddress.requireSession("invitation-a");
        secondAddress.requireAddress(); secondAddress.requireSession("invitation-a");

        firstAddress.requireAddress();
        var failure = assertThrows(IdentityProviderSetupException.class,
                () -> firstAddress.requireSession("invitation-a"));
        assertEquals("rate_limit_exceeded", failure.getError());
        secondAddress.requireSession("invitation-b");
        realBudget(buckets, "203.0.113.10", "other-realm").requireSession("invitation-a");
    }

    @Test
    public void realAddressBucketsStayIndependentAndSharedAcrossSetups() {
        var buckets = new HashMap<String, Integer>();
        var firstAddress = realBudget(buckets, "203.0.113.10", "realm");
        for (int i = 0; i < 5; i++) firstAddress.requireAddress();
        assertThrows(IdentityProviderSetupException.class, firstAddress::requireAddress);
        realBudget(buckets, "203.0.113.11", "realm").requireAddress();
    }

    private static SessionRateBudget realBudget(Map<String, Integer> buckets, String address, String realm) {
        SetupRateLimiter.Store store = (key, window, limit) -> buckets.merge(key, 1, Integer::sum) <= limit;
        byte[] key = "fixture-rate-key-for-budget-tests".getBytes(StandardCharsets.UTF_8);
        return new SessionRateBudget((category, limit) ->
                new SetupRateLimiter(store, key, category, limit, address).tryAcquire(realm, 100),
                (category, limit) -> new SetupRateLimiter(store, key, category, limit, address)
                        .tryAcquireForSession(realm, 100), 5, 2);
    }
}
