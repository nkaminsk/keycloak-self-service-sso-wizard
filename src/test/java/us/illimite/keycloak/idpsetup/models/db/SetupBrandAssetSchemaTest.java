package us.illimite.keycloak.idpsetup.models.db;

import static org.junit.Assert.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.sql.DriverManager;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.imageio.ImageIO;
import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.core.H2Database;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.repositories.profiles.SetupProfileRepository;
import us.illimite.keycloak.idpsetup.security.CompletionUrlPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.profiles.SetupProfileService;

/** Use the shipped schema rather than allowing Hibernate to invent a compatible binary column. */
public class SetupBrandAssetSchemaTest {
    @Test public void actualSchemaAcceptsSanitizedAssetUploadAndRead() throws Exception {
        SetupSchemaTest.withLiquibase(() -> {
            String url = "jdbc:h2:mem:branding-schema-" + UUID.randomUUID();
            try (var connection = DriverManager.getConnection(url)) {
                var database = new H2Database(); database.setConnection(new JdbcConnection(connection));
                new Liquibase(SetupSchemaTest.parse(database), new ClassLoaderResourceAccessor(), database)
                        .update(new Contexts(), new LabelExpression());
                var registry = new StandardServiceRegistryBuilder().applySettings(Map.of(
                        "hibernate.connection.driver_class", "org.h2.Driver", "hibernate.connection.url", url,
                        "hibernate.hbm2ddl.auto", "validate")).build();
                try (var factory = new MetadataSources(registry).addAnnotatedClass(SetupBrandAssetEntity.class)
                        .buildMetadata().buildSessionFactory(); var em = factory.createEntityManager()) {
                    var service = new SetupProfileService("realm", new SetupProfileRepository(em), Set::of,
                            () -> new CompletionUrlPolicy(Set.of(), false), ignored -> null, () -> null, () -> 1000L);
                    var bytes = new ByteArrayOutputStream();
                    ImageIO.write(new BufferedImage(8, 6, BufferedImage.TYPE_INT_ARGB), "png", bytes);
                    em.getTransaction().begin();
                    var uploaded = service.uploadAsset(new SetupLinkActor("owner", true, org -> false), bytes.toByteArray());
                    em.getTransaction().commit(); em.clear();
                    em.getTransaction().begin();
                    var publicImage = service.publicAsset(uploaded.id());
                    assertEquals("image/png", publicImage.mimeType());
                    assertEquals(8, publicImage.width()); assertEquals(6, publicImage.height());
                    var decoded = ImageIO.read(new java.io.ByteArrayInputStream(publicImage.bytes()));
                    assertEquals(8, decoded.getWidth()); assertEquals(6, decoded.getHeight());
                    assertEquals(uploaded.hash(), publicImage.hash());
                    em.getTransaction().commit();
                } finally { StandardServiceRegistryBuilder.destroy(registry); }
            }
        });
    }
}
