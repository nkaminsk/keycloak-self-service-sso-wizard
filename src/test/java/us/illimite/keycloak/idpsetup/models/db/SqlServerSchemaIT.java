package us.illimite.keycloak.idpsetup.models.db;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import java.net.URLClassLoader;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.SQLException;
import java.util.Properties;
import java.util.UUID;

import org.junit.Test;

import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.changelog.DatabaseChangeLog;
import liquibase.database.core.MSSQLDatabase;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;

/** Opt-in local SQL Server execution. Requires an operator-provided JDBC URL, driver and credentials. */
public class SqlServerSchemaIT {
    @Test
    public void freshSchemaPermitsMultipleUnopenedAndExchangedLinks() throws Exception {
        String url = System.getenv("IDP_SQLSERVER_JDBC_URL");
        assumeTrue("SQL Server fixture has not been explicitly configured", url != null && !url.isBlank());
        // Prevent this fixture from accidentally running against a public/cloud database.
        assertTrue("Only a local disposable SQL Server fixture is allowed", url.matches(
                "jdbc:sqlserver://(?:localhost|127\\.0\\.0\\.1)(?::[0-9]+)?;.*"));
        Properties credentials = new Properties();
        credentials.setProperty("user", requiredEnv("IDP_SQLSERVER_USER"));
        credentials.setProperty("password", requiredEnv("IDP_SQLSERVER_PASSWORD"));
        try (URLClassLoader loader = new URLClassLoader(new java.net.URL[] {
                Path.of(requiredEnv("IDP_SQLSERVER_DRIVER_JAR")).toUri().toURL() },
                ClassLoader.getPlatformClassLoader())) {
            Driver driver = (Driver) Class.forName("com.microsoft.sqlserver.jdbc.SQLServerDriver", true, loader)
                    .getConstructor().newInstance();
            String masterUrl = url.replaceAll("(?i);databaseName=[^;]*", "") + ";databaseName=master";
            String fixtureDatabase = "idp_fixture_" + UUID.randomUUID().toString().replace("-", "");
            String fixtureUrl = url.replaceAll("(?i);databaseName=[^;]*", "") + ";databaseName=" + fixtureDatabase;
            try (Connection control = driver.connect(masterUrl, credentials)) {
                execute(control, "CREATE DATABASE " + fixtureDatabase);
                try (Connection connection = driver.connect(fixtureUrl, credentials)) {
                    String schema = "dbo";
                    MSSQLDatabase database = new MSSQLDatabase();
                    database.setConnection(new JdbcConnection(connection));
                    database.setDefaultSchemaName(schema);
                    database.setLiquibaseSchemaName(schema);
                    SetupSchemaTest.withLiquibase(() -> {
                        var changelog = SetupSchemaTest.parse(database);
                        initialize(changelog, database);
                        int expectedChanges = changelog.getChangeSets().size();
                        assertEquals(expectedChanges, scalar(connection, "SELECT COUNT(*) FROM dbo.DATABASECHANGELOG"));
                        assertEquals(2, scalar(connection, "SELECT COUNT(*) FROM sys.indexes WHERE object_id="
                                + "OBJECT_ID('dbo.IDENTITY_PROVIDER_SETUP_LINK') AND is_unique=1 AND has_filter=1"));
                        assertEquals(2, scalar(connection, "SELECT COUNT(*) FROM sys.indexes WHERE object_id="
                                + "OBJECT_ID('dbo.IDENTITY_PROVIDER_SETUP_LINK') AND name IN ('IDX_SETUP_DUE_EXPIRY','IDX_SETUP_DUE_ACTIVATION')"));
                        exerciseLifecycle(connection, schema);
                        exerciseProfileUnicode(connection);
                        // A second startup is idempotent on the fresh schema.
                        initialize(SetupSchemaTest.parse(database), database);
                        assertEquals(expectedChanges, scalar(connection, "SELECT COUNT(*) FROM dbo.DATABASECHANGELOG"));
                        assertEquals(0, scalar(connection, "SELECT COUNT(*) FROM dbo.DATABASECHANGELOG WHERE EXECTYPE <> 'EXECUTED'"));
                    });
                } finally {
                    execute(control, "ALTER DATABASE " + fixtureDatabase + " SET SINGLE_USER WITH ROLLBACK IMMEDIATE");
                    execute(control, "DROP DATABASE " + fixtureDatabase);
                }
            }
        }
    }

    private static void initialize(DatabaseChangeLog changelog, MSSQLDatabase database) throws Exception {
        // The surrounding fixture owns the shared JDBC connection.
        new Liquibase(changelog, new ClassLoaderResourceAccessor(), database)
                .update(new Contexts(), new LabelExpression());
    }

    private static void exerciseLifecycle(Connection connection, String schema) throws SQLException {
        String table = schema + ".IDENTITY_PROVIDER_SETUP_LINK";
        insert(connection, schema, "one", "realm", "cap-one");
        insert(connection, schema, "two", "realm", "cap-two");
        insert(connection, schema, "three", "realm", "cap-three");
        assertThrows(SQLException.class, () -> insert(connection, schema, "duplicate-cap", "another-realm", "cap-one"));
        assertEquals(1, execute(connection, "UPDATE " + table + " SET TOKEN_HASH=NULL, SESSION_TOKEN_HASH='session-one'"
                + " WHERE REALM_ID='realm' AND TOKEN_HASH='cap-one' AND SESSION_TOKEN_HASH IS NULL"));
        assertEquals(0, execute(connection, "UPDATE " + table + " SET TOKEN_HASH=NULL, SESSION_TOKEN_HASH='replay'"
                + " WHERE REALM_ID='realm' AND TOKEN_HASH='cap-one' AND SESSION_TOKEN_HASH IS NULL"));
        assertThrows(SQLException.class, () -> execute(connection, "UPDATE " + table
                + " SET TOKEN_HASH=NULL, SESSION_TOKEN_HASH='session-one' WHERE ID='two'"));
        assertEquals(1, execute(connection, "UPDATE " + table
                + " SET TOKEN_HASH=NULL, SESSION_TOKEN_HASH='session-two' WHERE ID='two'"));
        assertEquals(2, scalar(connection, "SELECT COUNT(*) FROM " + table + " WHERE TOKEN_HASH IS NULL"));
        // Realm-scoped sessions permit the same hash in another realm, while capabilities stay global.
        insert(connection, schema, "other", "another-realm", "cap-other");
        assertEquals(1, execute(connection, "UPDATE " + table
                + " SET TOKEN_HASH=NULL, SESSION_TOKEN_HASH='session-one' WHERE ID='other'"));
    }

    private static void insert(Connection connection, String schema, String id, String realm, String capability) throws SQLException {
        try (var insert = connection.prepareStatement("INSERT INTO " + schema
                + ".IDENTITY_PROVIDER_SETUP_LINK (ID,REALM_ID,TOKEN_HASH,CREATED_AT,EXPIRES_AT,STATUS) VALUES (?,?,?,1,999999,'ACTIVE')")) {
            insert.setString(1, id); insert.setString(2, realm); insert.setString(3, capability);
            insert.executeUpdate();
        }
    }

    private static int execute(Connection connection, String sql) throws SQLException {
        try (var statement = connection.createStatement()) { return statement.executeUpdate(sql); }
    }

    private static void exerciseProfileUnicode(Connection connection) throws SQLException {
        String profileName = "企业 — illimité";
        try (var statement = connection.prepareStatement("INSERT INTO IDP_SETUP_PROFILE"
                + " (ID,REALM_ID,NAME,ENABLED,LATEST_REVISION,ROW_VERSION,CREATED_AT,UPDATED_AT) VALUES (?,?,?,1,1,0,1,1)")) {
            statement.setString(1, UUID.randomUUID().toString()); statement.setString(2, "realm");
            statement.setNString(3, profileName); statement.executeUpdate();
        }
        try (var statement = connection.createStatement(); var rows = statement.executeQuery("SELECT NAME FROM IDP_SETUP_PROFILE")) {
            assertTrue(rows.next()); assertEquals(profileName, rows.getString(1));
        }
    }

    private static int scalar(Connection connection, String sql) throws SQLException {
        try (var statement = connection.createStatement(); var result = statement.executeQuery(sql)) {
            assertTrue(result.next()); return result.getInt(1);
        }
    }

    private static String requiredEnv(String key) {
        String value = System.getenv(key);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Missing fixture setting " + key);
        return value;
    }
}
