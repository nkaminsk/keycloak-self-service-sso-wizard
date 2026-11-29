package us.illimite.keycloak.idpsetup.models.db;

import static org.junit.Assert.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.Scope;
import liquibase.change.core.AddUniqueConstraintChange;
import liquibase.change.core.CreateIndexChange;
import liquibase.change.core.CreateTableChange;
import liquibase.changelog.ChangeLogParameters;
import liquibase.changelog.DatabaseChangeLog;
import liquibase.database.Database;
import liquibase.database.OfflineConnection;
import liquibase.database.core.H2Database;
import liquibase.database.core.MSSQLDatabase;
import liquibase.database.core.MySQLDatabase;
import liquibase.database.core.PostgresDatabase;
import liquibase.database.jvm.JdbcConnection;
import liquibase.logging.core.JavaLogService;
import liquibase.parser.ChangeLogParserFactory;
import liquibase.resource.ClassLoaderResourceAccessor;
import liquibase.sqlgenerator.SqlGeneratorFactory;
import org.junit.Test;

/** Fresh-install rules for the core schema, checked against the DDL each supported database would run. */
public class SetupSchemaTest {
    public static final String CHANGELOG = "META-INF/idp-setup-changelog.xml";

    @Test
public void initialSchemaAndMaintenanceIndexesAreAdditive() throws Exception {
        withLiquibase(() -> {
            for (Database database : List.of(new PostgresDatabase(), new MySQLDatabase(), new MSSQLDatabase())) {
                var changelog = parse(database);
                var indexes = changelog.getChangeSets().stream().filter(set -> set.getId().equals("setup-maintenance-due-indexes"))
                        .findFirst().orElseThrow().getChanges();
                assertEquals(List.of("STATUS,EXPIRES_AT,ID", "STATUS,ACTIVATING_AT,ID"), indexes.stream().map(change -> {
                    var index = (CreateIndexChange) change;
                    assertEquals("IDENTITY_PROVIDER_SETUP_LINK", index.getTableName());
                    return index.getColumns().stream().map(column -> column.getName()).collect(java.util.stream.Collectors.joining(","));
                }).toList());
                var initial = changelog.getChangeSets().get(0);
                assertNull("Existing tables must fail rather than silently mark the schema installed", initial.getPreconditions());
                for (var change : initial.getChanges())
                    assertTrue("Fresh v0 schema contains an upgrade operation: " + change.getClass().getSimpleName(),
                            change instanceof CreateTableChange || change instanceof CreateIndexChange
                                    || change instanceof AddUniqueConstraintChange);
            }
        });
    }

    @Test
    public void freshDdlRetainsVendorBinaryUnicodeAndNullableUniqueRules() throws Exception {
        withLiquibase(() -> {
            for (Database database : List.of(new PostgresDatabase(), new MySQLDatabase(), new MSSQLDatabase())) {
                database.setConnection(new OfflineConnection("offline:" + database.getShortName()
                        + (database instanceof MSSQLDatabase ? "?version=16" : database instanceof MySQLDatabase ? "?version=8.4" : "?version=16"),
                        new ClassLoaderResourceAccessor()));
                database.setDefaultSchemaName("fixture_schema");
                String statements = String.join(";\n", sql(parse(database), database));
                assertTrue(statements, statements.matches("(?s).*CREATE UNIQUE (?:NONCLUSTERED )?INDEX IDX_IDP_SETUP_TOKEN_HASH .*"));
                assertTrue(statements, statements.matches("(?s).*CREATE UNIQUE (?:NONCLUSTERED )?INDEX IDX_IDP_SETUP_SESSION_HASH .*"));
                assertTrue(statements, statements.contains("UK_IDP_DOMAIN_REALM_NAME"));
                String userIdType = database instanceof MSSQLDatabase ? "NVARCHAR(255)" : "VARCHAR(255)";
                for (String column : List.of("CREATED_BY_USER_ID", "ACTOR_ID"))
                    assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).contains(column + " " + userIdType));
                String binaryType = database instanceof MSSQLDatabase ? "VARBINARY(MAX)"
                        : database instanceof PostgresDatabase ? "OID" : "BLOB";
                assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).contains("ASSET_BYTES " + binaryType));
                assertFalse(statements, statements.contains("DROP INDEX"));
                assertFalse(statements, statements.contains("ALTER COLUMN"));
                if (database instanceof MSSQLDatabase) {
                    assertTrue(statements, statements.contains("WHERE TOKEN_HASH IS NOT NULL"));
                    assertTrue(statements, statements.contains("WHERE SESSION_TOKEN_HASH IS NOT NULL"));
                    assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).contains("TOKEN_HASH VARCHAR(160)"));
                    assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).contains("NAME NVARCHAR(80)"));
                    assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).replace(" ", "").contains("POLICY_JSONNVARCHAR(MAX)"));
                } else {
                    assertFalse(statements, statements.contains("WHERE TOKEN_HASH IS NOT NULL"));
                    assertFalse(statements, statements.contains("WHERE SESSION_TOKEN_HASH IS NOT NULL"));
                }
                Files.createDirectories(Path.of("target/schema"));
                Files.writeString(Path.of("target/schema/" + database.getShortName() + "-initial.sql"), statements + ";\n");
            }
        });
    }

    @Test
    public void freshStartupIsIdempotentAndEnforcesCapabilityAndRealmSessionUniqueness() throws Exception {
        withLiquibase(() -> {
            try (var connection = DriverManager.getConnection("jdbc:h2:mem:v0_" + UUID.randomUUID())) {
                var database = new H2Database();
                database.setConnection(new JdbcConnection(connection));
                var baseline = new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database);
                baseline.update(1, new Contexts(), new LabelExpression());
                try (var insert = connection.createStatement()) {
                    insert.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,CREATED_AT,EXPIRES_AT,STATUS)"
                            + " VALUES ('existing','existing-realm',1,100,'ACTIVE')");
                }
                for (int startup = 0; startup < 2; startup++)
                    new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM DATABASECHANGELOG")) {
                        assertTrue(rows.next()); assertEquals(parse(database).getChangeSets().size(), rows.getInt(1));
                    }
                    try (var rows = statement.executeQuery("SELECT STATUS FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ID='existing'")) {
                        assertTrue(rows.next()); assertEquals("ACTIVE", rows.getString(1));
                    }
                    for (String id : List.of("one", "two", "three"))
                        statement.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,TOKEN_HASH,CREATED_AT,EXPIRES_AT,STATUS)"
                                + " VALUES ('" + id + "','realm','cap-" + id + "',1,999999,'CREATED')");
                    assertThrows(SQLException.class, () -> statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH='cap-one' WHERE ID='two'"));
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='one'");
                    assertThrows(SQLException.class, () -> statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='two'"));
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-two' WHERE ID='two'");
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET REALM_ID='another-realm',TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='three'");
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM IDENTITY_PROVIDER_SETUP_LINK WHERE REALM_ID <> 'existing-realm' AND ROW_VERSION=0 AND DRAFT_REVISION=0 AND REQUIRE_TWO_SUCCESSFUL_TESTS=false")) {
                        assertTrue(rows.next()); assertEquals(3, rows.getInt(1));
                    }
                }
            }
        });
    }

    @Test
    public void freshSchemaKeepsProfilesAndAssetsRealmOwnedByDefault() throws Exception {
        withLiquibase(() -> {
            try (var connection = DriverManager.getConnection("jdbc:h2:mem:instance_" + UUID.randomUUID())) {
                var database = new H2Database(); database.setConnection(new JdbcConnection(connection));
                new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    statement.executeUpdate("INSERT INTO IDP_SETUP_PROFILE (ID,REALM_ID,NAME,ENABLED,LATEST_REVISION,ROW_VERSION,CREATED_AT,UPDATED_AT)"
                            + " VALUES ('profile','master','Private',true,1,0,1,1)");
                    statement.executeUpdate("INSERT INTO IDP_SETUP_BRAND_ASSET (ID,REALM_ID,MIME_TYPE,ASSET_BYTES,WIDTH,HEIGHT,ASSET_HASH,CREATED_BY,CREATED_AT)"
                            + " VALUES ('asset','master','image/png',X'01',1,1,'hash','owner',1)");
                    for (String table : List.of("IDP_SETUP_PROFILE", "IDP_SETUP_BRAND_ASSET")) {
                        try (var rows = statement.executeQuery("SELECT COUNT(*) FROM " + table + " WHERE INSTANCE_SCOPE=false")) {
                            assertTrue(rows.next()); assertEquals(1, rows.getInt(1));
                        }
                        assertThrows(SQLException.class, () -> statement.executeUpdate("UPDATE " + table + " SET INSTANCE_SCOPE=NULL"));
                    }
                    try (var rows = statement.executeQuery("SELECT PROVISIONING_OFFERED,PROVISIONING_SCOPES FROM IDENTITY_PROVIDER_SETUP_LINK")) {
                        assertFalse("no rows yet", rows.next());
                    }
                }
            }
        });
    }

    @Test
    public void freshSchemaKeepsLinkOrganizationsUniqueAndCascadesRetention() throws Exception {
        withLiquibase(() -> {
            try (var connection = DriverManager.getConnection("jdbc:h2:mem:link_orgs_" + UUID.randomUUID())) {
                var database = new H2Database(); database.setConnection(new JdbcConnection(connection));
                new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    for (String id : List.of("shared", "realm"))
                        statement.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,CREATED_AT,EXPIRES_AT,STATUS)"
                                + " VALUES ('" + id + "','realm',1,999999,'ACTIVE')");
                    try (var rows = statement.executeQuery("SELECT PROVISIONING_OFFERED,PROVISIONING_SCOPES FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ID='shared'")) {
                        assertTrue(rows.next()); assertFalse(rows.getBoolean(1)); assertNull("no scopes unless offered", rows.getString(2));
                    }
                    statement.executeUpdate("INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('shared','org-a')");
                    statement.executeUpdate("INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('shared','org-b')");
                    assertThrows(SQLException.class, () -> statement.executeUpdate(
                            "INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('shared','org-b')"));
                    assertThrows("organization rows need their link", SQLException.class, () -> statement.executeUpdate(
                            "INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('missing','org-a')"));
                    statement.executeUpdate("DELETE FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ID='shared'");
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM IDP_SETUP_LINK_ORG")) {
                        assertTrue(rows.next()); assertEquals(0, rows.getInt(1));
                    }
                    try (var rows = statement.executeQuery("SELECT ID FROM IDENTITY_PROVIDER_SETUP_LINK")) {
                        assertTrue(rows.next()); assertEquals("realm", rows.getString(1)); assertFalse(rows.next());
                    }
                }
            }
        });
    }

    public static DatabaseChangeLog parse(Database database) throws Exception {
        var resources = new ClassLoaderResourceAccessor();
        return ChangeLogParserFactory.getInstance().getParser(CHANGELOG, resources)
                .parse(CHANGELOG, new ChangeLogParameters(database), resources);
    }

    private static List<String> sql(DatabaseChangeLog changelog, Database database) {
        List<String> sql = new ArrayList<>();
        for (var changeSet : changelog.getChangeSets()) for (var change : changeSet.getChanges()) {
            for (var generated : SqlGeneratorFactory.getInstance().generateSql(change, database)) {
                String statement = generated.toSql();
                for (var visitor : changeSet.getSqlVisitors()) {
                    if (visitor.getApplicableDbms() == null || visitor.getApplicableDbms().isEmpty()
                            || visitor.getApplicableDbms().contains(database.getShortName()))
                        statement = visitor.modifySql(statement, database);
                }
                sql.add(statement);
            }
        }
        return sql;
    }

    public static void withLiquibase(Scope.ScopedRunner runner) throws Exception {
        Scope.child(Map.of(Scope.Attr.logService.name(), new JavaLogService()), runner);
    }
}
