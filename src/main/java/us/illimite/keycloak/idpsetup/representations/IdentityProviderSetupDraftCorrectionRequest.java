package us.illimite.keycloak.idpsetup.representations;

import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAnySetter;

import us.illimite.keycloak.idpsetup.protocol.ProtocolValidationException;

/** Full typed replacement of one owned draft, guarded by its current revision. */
public final class IdentityProviderSetupDraftCorrectionRequest {
    private Long expectedDraftRevision;
    private String credentialAction;
    private IdentityProviderSetupDraftRequest draft;
    private final Map<String, Object> unknown = new LinkedHashMap<>();

    public Long getExpectedDraftRevision() { return expectedDraftRevision; }
    public void setExpectedDraftRevision(Long value) { expectedDraftRevision = value; }
    public String getCredentialAction() { return credentialAction; }
    public void setCredentialAction(String value) { credentialAction = value; }
    public IdentityProviderSetupDraftRequest getDraft() { return draft; }
    public void setDraft(IdentityProviderSetupDraftRequest value) { draft = value; }

    @JsonAnySetter
    public void captureUnknown(String name, Object value) { unknown.put(name, value); }

    public void validate() {
        if (!unknown.isEmpty()) throw ProtocolValidationException.unknownFields(unknown.keySet());
        if (expectedDraftRevision == null || expectedDraftRevision < 1)
            throw ProtocolValidationException.invalid("expectedDraftRevision");
        if (!"KEEP".equals(credentialAction) && !"REPLACE".equals(credentialAction))
            throw ProtocolValidationException.invalid("credentialAction");
        if (draft == null) throw ProtocolValidationException.invalid("draft");
        draft.validateNoUnknownFields();
        if (draft.getOidc() != null) draft.getOidc().validateNoUnknownFields();
        if (draft.getSaml() != null) draft.getSaml().validateNoUnknownFields();
    }
}
