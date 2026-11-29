package us.illimite.keycloak.idpsetup.jobs;

import java.util.Objects;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.jboss.logging.Logger;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;


/** One bounded run per node; timer submissions never wait for receivers. Owns its worker threads. */
public final class OutboxWorkers implements AutoCloseable {
    private static final Logger LOG=Logger.getLogger(OutboxWorkers.class);
    private final OutboxPolicy policy;
    private final BooleanSupplier dispatch;
    private final ExecutorService executor;
    private boolean running;
    private boolean closed;
    public OutboxWorkers(OutboxPolicy policy,BooleanSupplier dispatch) {
        this.policy=Objects.requireNonNull(policy);this.dispatch=Objects.requireNonNull(dispatch);
        executor=new ThreadPoolExecutor(policy.workers(),policy.workers(),0,TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(policy.workers()),task->{
                    var thread=new Thread(task,"idp-setup-outbox-worker");thread.setDaemon(true);return thread;
                },new ThreadPoolExecutor.AbortPolicy());
    }
    public synchronized boolean submit() {
        if(closed||running)return false;
        running=true;
        var remaining=new AtomicInteger(policy.workers());
        var attempts=new AtomicInteger();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(policy.runBudgetSeconds());
        for(int i=0;i<policy.workers();i++) executor.execute(()->{
            try {
                while(!Thread.currentThread().isInterrupted()&&System.nanoTime()<deadline
                        &&attempts.getAndIncrement()<policy.maxAttemptsPerRun()) {
                    if(!dispatch.getAsBoolean())break;
                }
            } catch(RuntimeException error) {
                LOG.warn("Webhook outbox worker stopped; a later maintenance tick will retry");
            } finally {
                if(remaining.decrementAndGet()==0) synchronized(OutboxWorkers.this){running=false;}
            }
        });
        return true;
    }
    public synchronized boolean isRunning() {return running;}
    @Override public void close() {
        synchronized(this){if(closed)return;closed=true;executor.shutdownNow();}
        try {executor.awaitTermination(2,TimeUnit.SECONDS);}
        catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
    }
}
