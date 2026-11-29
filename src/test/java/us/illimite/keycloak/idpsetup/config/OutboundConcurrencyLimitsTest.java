package us.illimite.keycloak.idpsetup.config;

import static org.junit.Assert.assertEquals;

import java.util.Map;

import org.junit.Test;

public class OutboundConcurrencyLimitsTest {
    @Test
    public void missingAndMalformedSettingsUseDefaults() {
        var defaults = new OutboundConcurrencyLimits(64, 4, 1_000);
        assertEquals(defaults, OutboundConcurrencyLimits.from(Map.of()));
        assertEquals(defaults, OutboundConcurrencyLimits.from(Map.of(
                OutboundConcurrencyLimits.MAX_CONCURRENCY, " ",
                OutboundConcurrencyLimits.MAX_PER_CONNECTION, "bad",
                OutboundConcurrencyLimits.ACQUIRE_WAIT_MILLIS, "999999999999")));
    }

    @Test
    public void parsedLimitsAreClampedToTheSharedBudgetAndWaitBounds() {
        assertEquals(new OutboundConcurrencyLimits(2, 2, 0), OutboundConcurrencyLimits.from(Map.of(
                OutboundConcurrencyLimits.MAX_CONCURRENCY, " 2 ",
                OutboundConcurrencyLimits.ACQUIRE_WAIT_MILLIS, "-1")));
        assertEquals(new OutboundConcurrencyLimits(1_024, 1, 10_000), OutboundConcurrencyLimits.from(Map.of(
                OutboundConcurrencyLimits.MAX_CONCURRENCY, "2000",
                OutboundConcurrencyLimits.MAX_PER_CONNECTION, "0",
                OutboundConcurrencyLimits.ACQUIRE_WAIT_MILLIS, "20000")));
    }
}
