package us.illimite.keycloak.idpsetup.representations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.protocol.ProtocolValidationException;

public class IdentityProviderSetupDraftCorrectionRequestTest {
    @Test
    public void correctionRequiresPositiveExpectedRevisionAndExplicitCredentialAction() {
        var request = new IdentityProviderSetupDraftCorrectionRequest();
        assertEquals("invalid_expected_draft_revision", assertThrows(ProtocolValidationException.class,
                request::validate).getCode());
        request.setExpectedDraftRevision(1L);
        assertEquals("invalid_credential_action", assertThrows(ProtocolValidationException.class,
                request::validate).getCode());
        request.setCredentialAction("KEEP");
        assertEquals("invalid_draft", assertThrows(ProtocolValidationException.class,
                request::validate).getCode());
    }

    @Test
    public void correctionRejectsUnsupportedTopLevelFields() {
        var request = new IdentityProviderSetupDraftCorrectionRequest();
        request.setExpectedDraftRevision(1L);
        request.setCredentialAction("KEEP");
        request.setDraft(new IdentityProviderSetupDraftRequest());
        request.captureUnknown("nativeConfig", "anything");
        assertEquals("unknown_fields", assertThrows(ProtocolValidationException.class,
                request::validate).getCode());
    }
}
