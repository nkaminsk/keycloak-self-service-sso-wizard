package us.illimite.keycloak.idpsetup.controller;

import static org.junit.Assert.*;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class StrictSetupRequestTest {
    public record Request(String name, Long expectedVersion, Boolean enabled) {}
    @Test public void metadataImportRejectsUnknownCredentialsAndCoercedTypes() {
        for (String json : java.util.List.of("{\"providerType\":\"oidc\",\"url\":\"https://idp.example\",\"clientSecret\":\"secret\"}",
                "{\"providerType\":123,\"url\":\"https://idp.example\"}",
                "{\"providerType\":\"oidc\",\"url\":\"a\",\"url\":\"b\"}"))
            org.junit.Assert.assertThrows(IllegalArgumentException.class, () -> StrictSetupRequest.read(
                new java.io.ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)),4096,
                us.illimite.keycloak.idpsetup.representations.MetadataImportRequest.class));
    }

    @Test public void deniesAmbiguousAuthorityAndOversizedBodies() {
        for (String invalid : new String[] {"null", "", "{\"name\":\"x\",\"extra\":true}",
                "{\"enabled\":\"true\"}", "{\"expectedVersion\":1.2}", "{\"name\":\"x\",\"name\":\"y\"}",
                "{\"name\":\"x\"} {}", "{\"expectedVersion\":\"12\"}"}) {
            assertThrows(invalid, IllegalArgumentException.class,
                    () -> StrictSetupRequest.read(input(invalid), 128, Request.class));
        }
        assertThrows(StrictSetupRequest.BoundedRequestException.class,
                () -> StrictSetupRequest.read(input(" ".repeat(130)), 128, Request.class));
    }
    @Test public void preservesTypedOptionalChoices() {
        var value = StrictSetupRequest.read(input("{\"name\":\"Example\",\"expectedVersion\":12,\"enabled\":false}"), 128, Request.class);
        assertEquals("Example", value.name()); assertEquals(Long.valueOf(12), value.expectedVersion());
        assertEquals(Boolean.FALSE, value.enabled());
    }
    private static ByteArrayInputStream input(String text) { return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)); }
}
