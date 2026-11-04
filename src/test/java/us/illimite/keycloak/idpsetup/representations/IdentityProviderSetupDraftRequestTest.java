package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.core.Response;
import org.junit.Test;
import us.illimite.keycloak.idpsetup.protocol.ProtocolValidationException;

public class IdentityProviderSetupDraftRequestTest {
    private final ObjectMapper json = new ObjectMapper();

    @Test
    public void creationRejectsNullMapperAsFieldValidation() throws Exception {
        var request = json.readValue("""
                {"providerType":"oidc","mappers":[null]}
                """, IdentityProviderSetupDraftRequest.class);

        var failure = assertThrows(ProtocolValidationException.class, request::validateNoUnknownFields);
        assertEquals("invalid_mappers", failure.getCode());
        assertEquals(Response.Status.BAD_REQUEST, failure.getStatus());
    }

    @Test
    public void correctionRejectsNullMapperAsFieldValidation() throws Exception {
        var request = json.readValue("""
                {"expectedDraftRevision":1,"credentialAction":"KEEP",
                 "draft":{"providerType":"oidc","mappers":[null]}}
                """, IdentityProviderSetupDraftCorrectionRequest.class);

        var failure = assertThrows(ProtocolValidationException.class, request::validate);
        assertEquals("invalid_mappers", failure.getCode());
        assertEquals(Response.Status.BAD_REQUEST, failure.getStatus());
    }
}
