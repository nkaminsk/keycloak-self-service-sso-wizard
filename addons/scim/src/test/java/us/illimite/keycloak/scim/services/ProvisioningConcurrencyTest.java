package us.illimite.keycloak.scim.services;

import static org.junit.Assert.*;

import java.time.*;
import java.util.List;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;
import org.junit.Test;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningResource;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningConnectionEntity;
import us.illimite.keycloak.scim.models.db.ProvisioningCredentialEntity;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningStore;
import us.illimite.keycloak.scim.security.ProvisioningCredentialService;

/** Transaction-sized lock harness. Native JPA/database acceptance remains a separate gate. */
public class ProvisioningConcurrencyTest {
    @Test public void concurrentExternalIdCreateSerializesAtConnectionAndCreatesOneUser() throws Exception {
        var fixture=new ProvisioningCoreTest();
        var store=new LockedStore(fixture.store);
        var service=new ProvisioningService(store,fixture.nativeUsers);
        store.arm();
        var pool=Executors.newFixedThreadPool(2);
        try {
            Future<ProvisioningResource> first=pool.submit(()->store.transaction(()->service.createUser(fixture.scope,"same",fixture.profile)));
            assertTrue(store.firstLock.await(2,TimeUnit.SECONDS));
            Future<ProvisioningResource> second=pool.submit(()->store.transaction(()->service.createUser(fixture.scope,"same",fixture.profile)));
            assertTrue(store.secondAttempt.await(2,TimeUnit.SECONDS));
            store.releaseFirst.countDown();
            assertEquals(first.get(2,TimeUnit.SECONDS).id(),second.get(2,TimeUnit.SECONDS).id());
            assertEquals(1,fixture.nativeUsers.users.size());
            assertEquals(1,fixture.store.bindings.size());
        } finally {store.releaseFirst.countDown();pool.shutdownNow();}
    }

    @Test public void revocationCommittedBeforeAuthenticationLockDeniesBearer() throws Exception {
        var fixture=new ProvisioningCoreTest();
        var store=new LockedStore(fixture.store);
        var credentials=new ProvisioningCredentialService(store,fixture.nativeUsers,Clock.fixed(Instant.ofEpochSecond(1000),ZoneOffset.UTC));
        var issued=store.transaction(()->credentials.issue(fixture.scope,2000));
        store.arm();
        var pool=Executors.newFixedThreadPool(2);
        try {
            Future<?> revoke=pool.submit(()->store.transaction(()->{credentials.revoke(fixture.scope,issued.id());return null;}));
            assertTrue(store.firstLock.await(2,TimeUnit.SECONDS));
            Future<Boolean> denied=pool.submit(()->store.transaction(()->{
                try {credentials.authenticate("realm",issued.secret());return false;}
                catch(ProvisioningException expected){return true;}
            }));
            assertTrue(store.secondAttempt.await(2,TimeUnit.SECONDS));
            store.releaseFirst.countDown();
            revoke.get(2,TimeUnit.SECONDS);
            assertTrue(denied.get(2,TimeUnit.SECONDS));
        } finally {store.releaseFirst.countDown();pool.shutdownNow();}
    }

    @Test public void concurrentSuspendAndStaleReactivateSerializeWithoutGlobalToggle() throws Exception {
        var fixture=new ProvisioningCoreTest();
        var store=new LockedStore(fixture.store);
        var service=new ProvisioningService(store,fixture.nativeUsers);
        var created=store.transaction(()->service.createUser(fixture.scope,"member",fixture.profile));
        store.arm();
        var pool=Executors.newFixedThreadPool(2);
        try {
            Future<ProvisioningResource> suspend=pool.submit(()->store.transaction(()->service.setActive(fixture.scope,created.id(),false,created.version())));
            assertTrue(store.firstLock.await(2,TimeUnit.SECONDS));
            Future<Boolean> stale=pool.submit(()->store.transaction(()->{
                try {service.setActive(fixture.scope,created.id(),true,created.version());return false;}
                catch(ProvisioningException expected){return true;}
            }));
            assertTrue(store.secondAttempt.await(2,TimeUnit.SECONDS));
            store.releaseFirst.countDown();
            var suspended=suspend.get(2,TimeUnit.SECONDS);
            assertTrue(stale.get(2,TimeUnit.SECONDS));
            assertFalse(suspended.active());
            assertTrue(fixture.nativeUsers.users.get(created.nativeId()).enabled);
            var restored=store.transaction(()->service.setActive(fixture.scope,created.id(),true,suspended.version()));
            assertTrue(restored.active());
            assertTrue(fixture.nativeUsers.users.get(created.nativeId()).enabled);
        } finally {store.releaseFirst.countDown();pool.shutdownNow();}
    }

    private static final class LockedStore implements ProvisioningStore {
        final ProvisioningCoreTest.MemoryStore delegate;
        final ReentrantLock lock=new ReentrantLock();
        CountDownLatch firstLock=new CountDownLatch(1),secondAttempt=new CountDownLatch(1),releaseFirst=new CountDownLatch(1);
        private int attempts;
        private boolean armed;
        LockedStore(ProvisioningCoreTest.MemoryStore delegate){this.delegate=delegate;}
        @Override public ProvisioningScope credentialScope(String realmId,String credentialId){return delegate.credentialScope(realmId,credentialId);}
        void arm(){attempts=0;armed=true;firstLock=new CountDownLatch(1);secondAttempt=new CountDownLatch(1);releaseFirst=new CountDownLatch(1);}
        <T> T transaction(Supplier<T> work){try{return work.get();}finally{while(lock.isHeldByCurrentThread())lock.unlock();}}
        public ProvisioningConnectionEntity lockConnection(ProvisioningScope scope){
            int attempt;
            synchronized(this){attempt=armed?++attempts:0;if(attempt==2)secondAttempt.countDown();}
            lock.lock();
            if(attempt==1){firstLock.countDown();try {if(!releaseFirst.await(2,TimeUnit.SECONDS))throw new AssertionError("second transaction did not reach connection lock");}
                catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new AssertionError(interrupted);}}
            return delegate.lockConnection(scope);
        }
        public ProvisioningConnectionEntity clientConnection(String realm,String client){return delegate.clientConnection(realm,client);}
        public ProvisionedResourceEntity lockResource(ProvisioningScope scope,String id){return delegate.lockResource(scope,id);}
        public ProvisionedResourceEntity findExternal(ProvisioningScope scope,String kind,String hash){return delegate.findExternal(scope,kind,hash);}
        public void insert(ProvisionedResourceEntity row){delegate.insert(row);}
        public void insert(ProvisioningCredentialEntity row){delegate.insert(row);}
        public ProvisioningCredentialEntity lockedCredential(ProvisioningScope scope, String id) {return delegate.lockedCredential(scope, id);}
        public long otherUserBindings(ProvisioningScope scope,String id){return delegate.otherUserBindings(scope,id);}
        public List<ProvisionedResourceEntity> resources(ProvisioningScope scope,String kind){return delegate.resources(scope,kind);}
        public List<ProvisionedResourceEntity> resourcesByNativeIds(ProvisioningScope scope,String kind,Set<String> nativeIds){
            return delegate.resourcesByNativeIds(scope,kind,nativeIds);
        }
        public List<CredentialUsage> credentialUsage(ProvisioningScope scope,int max){return delegate.credentialUsage(scope,max);}
        public void flush(){delegate.flush();}
    }
}
