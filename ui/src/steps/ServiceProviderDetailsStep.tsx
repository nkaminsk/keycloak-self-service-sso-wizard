import { Button, Alert, ClipboardCopy, FormGroup, Title } from "@patternfly/react-core";
import type { StepProps } from "./StepProps";

export const ServiceProviderDetailsStep = ({ data, registration, retryRegistration }: StepProps) => <>
  <Title headingLevel="h2" size="lg">Create application</Title>
  <p>Register a {data.providerType === "oidc" ? "confidential OpenID Connect" : "SAML"} application in your identity provider using these exact values.</p>
  {data.providerType === "oidc" && <p>Use Authorization Code with the client credentials exchanged by this server.</p>}
  {!registration ? <><Alert variant="info" isInline title="Application registration values unavailable" /><Button variant="secondary" onClick={retryRegistration}>Retry loading registration values</Button></> : <>
    {registration.temporaryTestCallback && <Alert variant="info" isInline title="Temporary test callback">Keep the live callback. Add this test callback alongside it and remove it after applying the update.</Alert>}
    <FormGroup label={data.providerType === "oidc" ? "Redirect URI / callback URL" : "Assertion consumer service (ACS) URL"} fieldId="redirect-uri">
      <ClipboardCopy isReadOnly textAriaLabel={data.providerType === "oidc" ? "Redirect URI" : "Assertion consumer service (ACS) URL"} data-testid="redirect-uri">{registration.redirectUri}</ClipboardCopy>
    </FormGroup>
    {data.providerType === "saml" && <FormGroup label="SP entity ID / Audience URI" fieldId="sp-entity-id">
      <ClipboardCopy isReadOnly textAriaLabel="SP entity ID / Audience URI" data-testid="sp-entity-id">{registration.entityId ?? ""}</ClipboardCopy>
    </FormGroup>}
    {registration.metadataUrl && <FormGroup label="SAML service-provider metadata" fieldId="sp-metadata"><ClipboardCopy isReadOnly data-testid="sp-metadata">{registration.metadataUrl}</ClipboardCopy></FormGroup>}
    <p>Save the application, then continue to enter its {data.providerType === "oidc" ? "OpenID configuration URL, client ID and credentials" : "metadata URL or manual settings"}.</p>
  </>}
</>;
