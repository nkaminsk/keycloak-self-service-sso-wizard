package us.illimite.keycloak.idpsetup.jobs;

import static org.junit.Assert.*;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.config.OutboxConfiguration;


public class OutboxWorkersTest {
    @Test public void parallelWorkersAreBoundedNonOverlappingAndCloseInterruptsOwnedWork() throws Exception {
        var entered=new CountDownLatch(2);var release=new CountDownLatch(1);var completed=new CountDownLatch(2);
        var calls=new AtomicInteger();
        var workers=new OutboxWorkers(OutboxConfiguration.defaults(),()->{
            calls.incrementAndGet();entered.countDown();
            try {release.await();} catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
            finally {completed.countDown();} return true;
        });
        try {
            assertTrue(workers.submit());assertTrue(entered.await(5,TimeUnit.SECONDS));
            for(int i=0;i<100;i++) assertFalse(workers.submit());
            assertEquals(2,calls.get());
            workers.close();assertTrue(completed.await(5,TimeUnit.SECONDS));
            assertFalse(workers.submit());assertEquals(2,calls.get());
        } finally {release.countDown();workers.close();}
    }
    @Test public void attemptsAreSharedAcrossWorkersAndAFinishedRunCanBeResubmitted() throws Exception {
        var calls=new AtomicInteger();
        var policy=OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_MAX_ATTEMPTS_PER_RUN","3"));
        try(var workers=new OutboxWorkers(policy,()->{calls.incrementAndGet();return true;})) {
            assertTrue(workers.submit()); awaitIdle(workers); assertEquals(3,calls.get());
            assertTrue(workers.submit()); awaitIdle(workers); assertEquals(6,calls.get());
        }
    }
    @Test public void workerExceptionReleasesRunForLaterMaintenanceTicks() throws Exception {
        var calls=new AtomicInteger();
        try(var workers=new OutboxWorkers(OutboxConfiguration.defaults(),()->{calls.incrementAndGet();throw new IllegalStateException("test failure");})) {
            assertTrue(workers.submit());awaitIdle(workers);
            assertTrue(workers.submit());awaitIdle(workers); assertEquals(4,calls.get());
        }
    }
    @Test public void noNewAttemptStartsAfterWallClockBudget() throws Exception {
        var calls=new AtomicInteger();var policy=OutboxConfiguration.from(Map.of("KC_IDP_SETUP_OUTBOX_RUN_BUDGET_SECONDS","1","KC_IDP_SETUP_OUTBOX_WORKERS","1"));
        try(var workers=new OutboxWorkers(policy,()->{
            calls.incrementAndGet();try{Thread.sleep(1100);}catch(InterruptedException error){Thread.currentThread().interrupt();}return true;
        })) {
            assertTrue(workers.submit());awaitIdle(workers);assertEquals(1,calls.get());
        }
    }
    static void awaitIdle(OutboxWorkers workers) throws Exception {
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(5);
        while(workers.isRunning()&&System.nanoTime()<deadline) Thread.sleep(5);
        assertFalse(workers.isRunning());
    }
}
