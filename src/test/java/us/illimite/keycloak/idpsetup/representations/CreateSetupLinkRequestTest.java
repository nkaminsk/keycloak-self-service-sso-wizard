package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.*;
import org.junit.Test;
import org.keycloak.util.JsonSerialization;

public class CreateSetupLinkRequestTest {
    @Test public void issuerCannotInjectAPolicyDocumentIntoLinkCreation() throws Exception {
        CreateIdentityProviderSetupLinkRequest request = JsonSerialization.readValue(
                "{\"profileId\":\"profile\",\"policy\":{\"allowedProtocols\":[\"saml\"]}}",
                CreateIdentityProviderSetupLinkRequest.class);
        assertThrows(IllegalArgumentException.class, request::validateNoUnknownFields);
    }
}
