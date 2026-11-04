package us.illimite.keycloak.idpsetup.jpa;

import static org.junit.Assert.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

/** Fresh-install contract, preserving the effective core schema, excluding the obsolete duplicate target alias. */
public class SetupSchemaTest {
    public static final String CHANGELOG = "META-INF/idp-setup-changelog.xml";

    @Test
    public void initialSchemaPreservesEveryCurrentColumnDefaultConstraintAndIndex() throws Exception {
        withLiquibase(() -> {
            var mapper = new ObjectMapper();
            JsonNode contract;
            try (var input = SetupSchemaTest.class.getResourceAsStream("/schema/core-v0-contract.json")) {
                assertNotNull(input);
                contract = mapper.readTree(input);
            }
            for (Database database : List.of(new PostgresDatabase(), new MySQLDatabase(), new MSSQLDatabase())) {
                var changelog = parse(database);
                assertEquals("Initial schema plus additive organization, workspace and instance ownership migrations", 4, changelog.getChangeSets().size());
                var initial = changelog.getChangeSets().get(0);
                assertNull("Existing tables must fail rather than silently mark the schema installed", initial.getPreconditions());
                Map<String, Object> tables = new LinkedHashMap<>();
                Map<String, Object> indexes = new LinkedHashMap<>();
                for (var change : initial.getChanges()) {
                    if (change instanceof CreateTableChange table) {
                        Map<String, Object> columns = new LinkedHashMap<>();
                        for (var column : table.getColumns()) {
                            var constraints = column.getConstraints();
                            Map<String, Object> definition = new LinkedHashMap<>();
                            definition.put("type", column.getType());
                            definition.put("nullable", constraints == null || !Boolean.FALSE.equals(constraints.isNullable()));
                            definition.put("primaryKey", constraints != null && Boolean.TRUE.equals(constraints.isPrimaryKey()));
                            Object value = column.getDefaultValueObject();
                            definition.put("default", value == null ? null : value.toString());
                            columns.put(column.getName(), definition);
                        }
                        tables.put(table.getTableName(), columns);
                    } else if (change instanceof CreateIndexChange index) {
                        indexes.put(index.getIndexName(), Map.of("table", index.getTableName(), "columns",
                                index.getColumns().stream().map(column -> column.getName()).toList(),
                                "unique", Boolean.TRUE.equals(index.isUnique())));
                    } else if (change instanceof AddUniqueConstraintChange unique) {
                        indexes.put(unique.getConstraintName(), Map.of("table", unique.getTableName(), "columns",
                                List.of(unique.getColumnNames().split(",")), "unique", true));
                    } else {
                        fail("Fresh v0 schema contains an upgrade operation: " + change.getClass().getSimpleName());
                    }
                }
                var expected = contract.deepCopy();
                expected.get("tables").elements().forEachRemaining(table -> table.elements().forEachRemaining(column -> {
                    var definition = (com.fasterxml.jackson.databind.node.ObjectNode) column;
                    if (database instanceof MSSQLDatabase && definition.get("sqlServerUnicode").asBoolean())
                        definition.put("type", definition.get("type").asText().equals("TEXT") ? "NVARCHAR(MAX)"
                                : definition.get("type").asText().replace("VARCHAR(", "NVARCHAR("));
                    definition.remove("sqlServerUnicode");
                }));
                assertEquals(database.getShortName() + " columns", expected.get("tables"), mapper.valueToTree(tables));
                assertEquals(database.getShortName() + " indexes", expected.get("indexes"), mapper.valueToTree(indexes));
                Map<String, List<String>> workspaceIndexes = new LinkedHashMap<>();
                for (var change : changelog.getChangeSets().get(2).getChanges()) {
                    assertTrue(change instanceof CreateIndexChange);
                    var index = (CreateIndexChange) change;
                    workspaceIndexes.put(index.getIndexName(), index.getColumns().stream().map(column -> column.getName()).toList());
                }
                assertEquals(Map.of("IDX_SETUP_GLOBAL_HISTORY", List.of("CREATED_AT", "ID"),
                        "IDX_AUDIT_GLOBAL_HISTORY", List.of("CREATED_AT", "ID"),
                        "IDX_AUDIT_SCOPE_HISTORY", List.of("REALM_ID", "ORGANIZATION_ID", "CREATED_AT", "ID"),
                        "IDX_AUDIT_LINK_HISTORY", List.of("SETUP_LINK_ID", "CREATED_AT", "ID")), workspaceIndexes);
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
                String binaryType = database instanceof MSSQLDatabase ? "VARBINARY(MAX)"
                        : database instanceof PostgresDatabase ? "OID" : "BLOB";
                assertTrue(statements, statements.toUpperCase(java.util.Locale.ROOT).contains("ASSET_BYTES " + binaryType));
                assertFalse(statements, statements.contains("DROP INDEX"));
                assertFalse(statements, statements.contains("ALTER COLUMN"));
                assertFalse(statements, statements.contains("IDP_PROVISION_"));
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
                for (int startup = 0; startup < 2; startup++)
                    new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM DATABASECHANGELOG")) {
                        assertTrue(rows.next()); assertEquals(4, rows.getInt(1));
                    }
                    for (String id : List.of("one", "two", "three"))
                        statement.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,TOKEN_HASH,CREATED_AT,EXPIRES_AT,STATUS)"
                                + " VALUES ('" + id + "','realm','cap-" + id + "',1,999999,'CREATED')");
                    assertThrows(SQLException.class, () -> statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH='cap-one' WHERE ID='two'"));
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='one'");
                    assertThrows(SQLException.class, () -> statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='two'"));
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-two' WHERE ID='two'");
                    statement.executeUpdate("UPDATE IDENTITY_PROVIDER_SETUP_LINK SET REALM_ID='another-realm',TOKEN_HASH=NULL,SESSION_TOKEN_HASH='session-one' WHERE ID='three'");
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ROW_VERSION=0 AND DRAFT_REVISION=0 AND REQUIRE_TWO_SUCCESSFUL_TESTS=false")) {
                        assertTrue(rows.next()); assertEquals(3, rows.getInt(1));
                    }
                }
            }
        });
    }

    @Test
    public void instanceOwnershipMigrationKeepsExistingMasterAndOtherRealmRowsPrivate() throws Exception {
        withLiquibase(() -> {
            try (var connection = DriverManager.getConnection("jdbc:h2:mem:instance_upgrade_" + UUID.randomUUID())) {
                var database = new H2Database(); database.setConnection(new JdbcConnection(connection));
                new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(3, new Contexts(), new LabelExpression());
                try(var statement=connection.createStatement()) {
                    for(String realm:List.of("master","customer")) {
                        statement.executeUpdate("INSERT INTO IDP_SETUP_PROFILE (ID,REALM_ID,NAME,ENABLED,LATEST_REVISION,ROW_VERSION,CREATED_AT,UPDATED_AT) VALUES ('"+realm+"','"+realm+"','Private',true,1,0,1,1)");
                        statement.executeUpdate("INSERT INTO IDP_SETUP_BRAND_ASSET (ID,REALM_ID,MIME_TYPE,ASSET_BYTES,WIDTH,HEIGHT,ASSET_HASH,CREATED_BY,CREATED_AT) VALUES ('"+realm+"','"+realm+"','image/png',X'01',1,1,'hash','owner',1)");
                    }
                }
                new Liquibase(parse(database),new ClassLoaderResourceAccessor(),database).update(new Contexts(),new LabelExpression());
                try(var statement=connection.createStatement()) {
                    for(String table:List.of("IDP_SETUP_PROFILE","IDP_SETUP_BRAND_ASSET")) {
                        try(var rows=statement.executeQuery("SELECT COUNT(*) FROM "+table+" WHERE INSTANCE_SCOPE=false")) {
                            assertTrue(rows.next());assertEquals(2,rows.getInt(1));
                        }
                        assertThrows(SQLException.class,()->statement.executeUpdate("UPDATE "+table+" SET INSTANCE_SCOPE=NULL"));
                    }
                }
            }
        });
    }

    @Test
    public void multiOrganizationMigrationBackfillsExistingLinksAndCascadesRetention() throws Exception {
        withLiquibase(() -> {
            try (var connection = DriverManager.getConnection("jdbc:h2:mem:multi_upgrade_" + UUID.randomUUID())) {
                var database = new H2Database(); database.setConnection(new JdbcConnection(connection));
                new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database)
                        .update(1, new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    statement.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,ORGANIZATION_ID,CREATED_AT,EXPIRES_AT,STATUS)"
                            + " VALUES ('legacy-org','realm','org-a',1,999999,'ACTIVE')");
                    statement.executeUpdate("INSERT INTO IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,CREATED_AT,EXPIRES_AT,STATUS)"
                            + " VALUES ('legacy-realm','realm',1,999999,'ACTIVE')");
                }
                new Liquibase(parse(database), new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
                try (var statement = connection.createStatement()) {
                    try (var rows = statement.executeQuery("SELECT LINK_ID,ORGANIZATION_ID FROM IDP_SETUP_LINK_ORG")) {
                        assertTrue(rows.next()); assertEquals("legacy-org", rows.getString(1));
                        assertEquals("org-a", rows.getString(2)); assertFalse(rows.next());
                    }
                    statement.executeUpdate("INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('legacy-org','org-b')");
                    assertThrows(SQLException.class, () -> statement.executeUpdate(
                            "INSERT INTO IDP_SETUP_LINK_ORG (LINK_ID,ORGANIZATION_ID) VALUES ('legacy-org','org-b')"));
                    statement.executeUpdate("DELETE FROM IDENTITY_PROVIDER_SETUP_LINK WHERE ID='legacy-org'");
                    try (var rows = statement.executeQuery("SELECT COUNT(*) FROM IDP_SETUP_LINK_ORG")) {
                        assertTrue(rows.next()); assertEquals(0, rows.getInt(1));
                    }
                    try (var rows = statement.executeQuery("SELECT ID FROM IDENTITY_PROVIDER_SETUP_LINK")) {
                        assertTrue(rows.next()); assertEquals("legacy-realm", rows.getString(1)); assertFalse(rows.next());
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
