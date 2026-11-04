package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.*;
import java.util.HashSet;
import java.util.Set;
import org.junit.Test;
import org.keycloak.util.JsonSerialization;

public class SetupRegistrationTest {
    @Test public void nativeSerializationKeepsAllFiveFieldsIncludingInapplicableAndUnavailableValues() throws Exception {
        var oidc = new SetupRegistration("oidc", "https://login.example/realms/customer/broker/setup-oidc/endpoint",
                null, false, null);
        var json = JsonSerialization.mapper.readTree(JsonSerialization.writeValueAsString(oidc));
        var fields = new HashSet<String>(); json.fieldNames().forEachRemaining(fields::add);
        assertEquals(Set.of("providerType", "redirectUri", "entityId", "temporaryTestCallback", "metadataUrl"), fields);
        assertTrue(json.has("entityId")); assertTrue(json.get("entityId").isNull());
        assertTrue(json.has("metadataUrl")); assertTrue(json.get("metadataUrl").isNull());
        assertEquals("oidc", json.get("providerType").textValue());
        assertEquals(oidc.redirectUri(), json.get("redirectUri").textValue());
        assertFalse(json.get("temporaryTestCallback").booleanValue());

        var saml = new SetupRegistration("saml", "https://login.example/realms/customer/broker/setup-saml/endpoint",
                "urn:customer:sp", true, null);
        var samlJson = JsonSerialization.mapper.readTree(JsonSerialization.writeValueAsString(saml));
        assertEquals("urn:customer:sp", samlJson.get("entityId").textValue());
        assertTrue(samlJson.has("metadataUrl")); assertTrue(samlJson.get("metadataUrl").isNull());
        assertTrue(samlJson.get("temporaryTestCallback").booleanValue());
    }
}
