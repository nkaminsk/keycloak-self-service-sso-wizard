import { ContextHelp } from "../ContextHelp";
import { ClipboardCopy, FormGroup } from "@patternfly/react-core";
import type { ProviderType } from "../wizard";

/** Registration values for the exact draft, using the native callback supplied by the server. */
export function BrokerDetails({ providerType, redirectUri, updating }: {
  providerType: ProviderType;
  redirectUri: string;
  updating: boolean;
}) {
  const saml = providerType === "saml";
  const callbackLabel = saml ? "Assertion consumer service (ACS) URL" : "Redirect URI";
  return <section aria-label="Identity provider registration">
    {updating && <p className="pf-v5-u-mb-md">
      Keep your live callback. Add this temporary test callback alongside it, then remove it after the update.
    </p>}
    <FormGroup label={callbackLabel} fieldId="redirect-uri" labelIcon={<ContextHelp label="sign-in callback">Your identity provider sends the sign-in response to this exact URL.</ContextHelp>}>
      <p className="pf-v5-u-mb-sm">
        {saml
          ? "Add this ACS URL to your provider, or import the metadata below, before testing."
          : "Add this exact redirect URI to your OIDC application before testing."}
      </p>
      <ClipboardCopy isReadOnly textAriaLabel={callbackLabel} data-testid="redirect-uri">
        {redirectUri}
      </ClipboardCopy>
    </FormGroup>
    {saml && <FormGroup label="SAML service-provider metadata" fieldId="sp-metadata" className="pf-v5-u-mt-md">
      <p className="pf-v5-u-mb-sm">
        Download this XML and import it into your provider, if supported.
        {updating && " Preserve the live callback when importing."}
      </p>
      <ClipboardCopy isReadOnly textAriaLabel="SAML SP metadata URL" data-testid="sp-metadata">
        {`${redirectUri}/descriptor`}
      </ClipboardCopy>
    </FormGroup>}
  </section>;
}
