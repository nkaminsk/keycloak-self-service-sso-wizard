package us.illimite.keycloak.idpsetup.jobs;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import org.junit.Test;
import static org.junit.Assert.*;

import us.illimite.keycloak.idpsetup.repositories.invitations.SetupLinkRepository.DueLink;

public class SetupMaintenanceTest {
    @Test public void committedRetentionBatchesContinueUntilAnIncompletePage() {
        var remaining = new AtomicInteger(2510);
        var calls = new AtomicInteger();
        SetupMaintenance.drain(() -> {
            calls.incrementAndGet();
            return remaining.getAndUpdate(n -> Math.max(0, n - 500)) >= 500 ? 500 : 10;
        });
        assertEquals(6, calls.get());
        assertEquals(0, remaining.get());
    }

    @Test public void aFailedRowDoesNotBlockOtherRealmsOrLaterPages() {
        var due = IntStream.range(0, 225).mapToObj(i -> new DueLink("link-" + i, "realm-" + (i % 3), i)).toList();
        var committed = new HashSet<String>();
        var pages = new ArrayList<Integer>();
        SetupMaintenance.visitDue(after -> {
            int start = after == null ? 0 : after.timestamp() + 1;
            pages.add(start);
            return due.subList(start, Math.min(start + 100, due.size()));
        }, (realm, batch) -> {
            assertTrue(batch.stream().allMatch(link -> realm.equals(link.realmId())));
            if (batch.stream().anyMatch(link -> link.id().equals("link-19"))) throw new IllegalStateException("failed row");
            for (var row : batch) assertTrue(committed.add(row.id()));
        });
        assertEquals(List.of(0,100,200), pages);
        assertEquals(224, committed.size());
        assertFalse(committed.contains("link-19"));
    }

    @Test public void timerTicksCoalesceWhileTheWorkerIsDraining() {
        var pending = new ArrayList<Runnable>();
        var calls = new AtomicInteger();
        var tick = SetupMaintenance.background(pending::add, calls::incrementAndGet);
        tick.run(); tick.run();
        assertEquals(1, pending.size());
        pending.remove(0).run();
        tick.run();
        pending.remove(0).run();
        assertEquals(2, calls.get());
    }
}
