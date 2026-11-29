package us.illimite.keycloak.idpsetup.services.integrations;

import static org.junit.Assert.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import jakarta.persistence.EntityManager;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.db.IntegrationEventEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookDeliveryEntity;
import us.illimite.keycloak.idpsetup.models.db.WebhookTargetEntity;
import us.illimite.keycloak.idpsetup.models.integrations.IntegrationEvent;
import us.illimite.keycloak.idpsetup.repositories.integrations.IntegrationInspectionRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxEventRepository;
import us.illimite.keycloak.idpsetup.repositories.integrations.OutboxStore;
import us.illimite.keycloak.idpsetup.security.WebhookSecrets;

public class OutboxDispatcherTest {
    @Test public void duplicateAttemptUsesSameEventIdAndRetryStopsAfterFive() {
        var registry = new StandardServiceRegistryBuilder().applySetting("hibernate.connection.driver_class","org.h2.Driver")
                .applySetting("hibernate.connection.url","jdbc:h2:mem:dispatch"+System.nanoTime())
                .applySetting("hibernate.hbm2ddl.auto","create-drop").build();
        try(SessionFactory factory = new MetadataSources(registry).addAnnotatedClass(IntegrationEventEntity.class)
                .addAnnotatedClass(WebhookTargetEntity.class).addAnnotatedClass(WebhookDeliveryEntity.class)
                .buildMetadata().buildSessionFactory()) {
            byte[] master="0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
            WebhookSecrets secrets=new WebhookSecrets(master);
            EntityManager em=factory.createEntityManager(); em.getTransaction().begin();
            WebhookTargetEntity hook=new WebhookTargetEntity(); hook.id="hook"; hook.realmId="realm";
            hook.targetUrl="HTTPS://Owner.Example/old/../hook"; hook.approvedOrigin="https://owner.example"; hook.enabled=true;
            hook.keyCiphertext=secrets.encryptRealm("realm","hook","delivery-secret-value".getBytes(StandardCharsets.UTF_8)); em.persist(hook);
            new OutboxService(new OutboxEventRepository(em)).record(new IntegrationEvent("event","realm","org","resource",
                    IntegrationEvent.Category.SETUP, IntegrationEvent.Status.ACTIVE,1,1,1));
            em.getTransaction().commit(); em.close();
            AtomicInteger calls=new AtomicInteger();
            OutboxDispatcher dispatcher=new OutboxDispatcher(new OutboxStore(factory),secrets,
                    Set.of("https://owner.example"),false,(uri,id,json,key)->{
                        assertEquals("event",id); assertEquals("https://owner.example/hook",uri.toString());
                        assertArrayEquals("delivery-secret-value".getBytes(StandardCharsets.UTF_8),key);
                        calls.incrementAndGet(); return 503;
                    });
            for(int i=0;i<5;i++) assertTrue(dispatcher.dispatchOne(10000+i*4000L));
            assertFalse(dispatcher.dispatchOne(40000));
            assertEquals(5,calls.get());
            em=factory.createEntityManager();
            assertEquals("FAILED",new IntegrationInspectionRepository(em).deliveries("realm","org",0,10).get(0).state());
            em.close();
        }
    }
}
