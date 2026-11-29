package us.illimite.keycloak.idpsetup.clients.http;

import static org.junit.Assert.*;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

/** Outbound calls share a JVM budget, but no single connection or invitation may consume all of it. */
public class OutboundBulkheadTest {

    @Test
    public void onePartitionCannotConsumeAnotherPartitionsCapacity() throws Exception {
        var bulkhead = new OutboundBulkhead(4, 2, 50);
        var first = bulkhead.acquire("oidc:tenant-a");
        var second = bulkhead.acquire("oidc:tenant-a");

        assertThrows(OutboundBulkhead.BusyException.class, () -> bulkhead.acquire("oidc:tenant-a"));
        try (var other = bulkhead.acquire("oidc:tenant-b")) {
            assertNotNull(other);
        }
        first.close(); second.close();
    }

    @Test
    public void globalBudgetStillBoundsEveryPartitionTogether() throws Exception {
        var bulkhead = new OutboundBulkhead(2, 2, 50);
        var a = bulkhead.acquire("a");
        var b = bulkhead.acquire("b");

        assertThrows(OutboundBulkhead.BusyException.class, () -> bulkhead.acquire("c"));
        a.close();
        bulkhead.acquire("c").close();
        b.close();
    }

    @Test
    public void callersWaitBrieflyForCapacityInsteadOfFailingImmediately() throws Exception {
        var bulkhead = new OutboundBulkhead(1, 1, 2_000);
        var held = bulkhead.acquire("a");
        var released = new CountDownLatch(1);
        new Thread(() -> { sleep(150); held.close(); released.countDown(); }).start();

        long started = System.nanoTime();
        bulkhead.acquire("b").close();
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(released.await(1, TimeUnit.SECONDS));
        assertTrue("waited " + waited + " ms", waited >= 100 && waited < 2_000);
    }

    @Test
    public void releasingIsIdempotentAndIdlePartitionsAreForgotten() throws Exception {
        var bulkhead = new OutboundBulkhead(1, 1, 50);
        var permit = bulkhead.acquire("invitation-1");
        permit.close();
        permit.close();

        bulkhead.acquire("invitation-2").close();
        assertEquals(0, bulkhead.activePartitions());
    }

    @Test
    public void rejectsNonPositiveLimits() {
        assertThrows(IllegalArgumentException.class, () -> new OutboundBulkhead(0, 1, 10));
        assertThrows(IllegalArgumentException.class, () -> new OutboundBulkhead(2, 3, 10));
        assertThrows(IllegalArgumentException.class, () -> new OutboundBulkhead(2, 1, -1));
    }

    private static void sleep(long millis) {
        try { Thread.sleep(millis); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
