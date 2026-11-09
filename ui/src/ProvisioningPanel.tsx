import { Alert, Button, Title } from "@patternfly/react-core";
import { useState } from "react";
import { SetupApiError, type ProvisioningIssued } from "./api";
import { describeScopes } from "./scopeDescription";

type Props = {
  /** True once the invitation has issued its provisioning token. */
  provisioningEnabled: boolean;
  provisioningWithdrawn?: boolean;
  /** The SCIM token scopes the issuer chose, such as get:users. */
  scopes: string[];
  onTurnOn: () => Promise<ProvisioningIssued>;
  /** On an add-provisioning page provisioning is the whole task: no "optional" label, no skip. */
  standalone?: boolean;
};

const ALREADY_SET_UP = "Provisioning was set up for this connection.";

function CopyValue({ label, value }: { label: string; value: string }) {
  const [copy, setCopy] = useState<"idle" | "copied" | "failed">("idle");
  const copyValue = () => {
    // The clipboard is missing on insecure origins and can be refused; the value stays selectable either way.
    const write = navigator.clipboard?.writeText(value);
    if (!write) { setCopy("failed"); return; }
    void write.then(() => setCopy("copied"), () => setCopy("failed"));
  };
  return (
    <div className="sso-provisioning-value">
      <div className="sso-provisioning-label">{label}</div>
      <code>{value}</code>
      <Button variant="secondary" size="sm" aria-label={`Copy ${label}`} onClick={copyValue}>
        {copy === "copied" ? "Copied" : "Copy"}</Button>
      {copy === "failed" && <p role="alert" className="sso-provisioning-copy-failed">
        Copy failed. Select the value and copy it yourself.</p>}
    </div>
  );
}

/** Optional step after activation: issues one SCIM token for the just-activated connection. */
export function ProvisioningPanel({ provisioningEnabled, provisioningWithdrawn, scopes, onTurnOn, standalone = false }: Props) {
  const groups = scopes.some((scope) => scope.endsWith(":groups"));
  const [state, setState] = useState<"intro" | "working" | "issued" | "already" | "skipped" | "withdrawn" | "targetChanged">(
    provisioningWithdrawn ? "withdrawn" : provisioningEnabled ? "already" : "intro");
  const [issued, setIssued] = useState<ProvisioningIssued>();
  const [error, setError] = useState<string>();

  if (state === "skipped") return null;

  const turnOn = async () => {
    setState("working");
    setError(undefined);
    try {
      setIssued(await onTurnOn());
      setState("issued");
    } catch (failure) {
      if (failure instanceof SetupApiError && failure.code === "provisioning_already_enabled") {
        setState("already");
      } else if (failure instanceof SetupApiError && failure.code === "provisioning_withdrawn") {
        setState("withdrawn");
      } else if (failure instanceof SetupApiError && failure.code === "provisioning_target_changed") {
        setState("targetChanged");
      } else if (failure instanceof SetupApiError && failure.code === "provisioning_limit_reached") {
        setError("This connection has reached its provisioning limit. Contact the person who sent this link.");
        setState("intro");
      } else {
        setError("Provisioning could not be turned on. Try again, or contact the person who sent this link.");
        setState("intro");
      }
    }
  };

  return (
    <section className="sso-provisioning sso-top" aria-labelledby="sso-provisioning-title">
      <Title headingLevel="h2" id="sso-provisioning-title">{standalone ? "Provisioning" : "Provisioning (optional)"}</Title>
      {state === "already" && <p>{ALREADY_SET_UP}</p>}
      {state === "withdrawn" && <Alert variant="info" isInline title="Provisioning offer withdrawn">
        Contact the person who sent this link if you still need provisioning.
      </Alert>}
      {state === "targetChanged" && <Alert variant="info" isInline title="This connection changed after the link was issued">
        Ask the person who sent this link for a new provisioning link.
      </Alert>}
      {(state === "intro" || state === "working") && (
        <>
          {!standalone && <p>Provisioning keeps users and groups in sync from your directory. You can skip this.</p>}
          {error && <Alert variant="danger" isInline title={error} />}
          <nav aria-label="Provisioning choice" className="sso-actions">
            <Button variant="primary" isLoading={state === "working"} isDisabled={state === "working"}
              onClick={() => void turnOn()}>Turn on provisioning</Button>
            {!standalone && <Button variant="link" isDisabled={state === "working"} onClick={() => setState("skipped")}>Skip</Button>}
          </nav>
        </>
      )}
      {state === "issued" && issued && (
        <>
          <Alert variant="warning" isInline title="Copy this token now. You won't see it again." />
          <p>In your directory, add a SCIM provisioning app and enter these values.</p>
          <CopyValue label="SCIM base URL" value={issued.scimBaseUrl} />
          <CopyValue label="Token" value={issued.token} />
          <p><strong>Expires</strong> {new Date(issued.expiresAt * 1000).toLocaleDateString()}</p>
          <p>{describeScopes(scopes)}</p>
          <Title headingLevel="h3">Attributes to send</Title>
          <ul>
            <li><code>userName</code></li>
            <li><code>emails[primary]</code></li>
            <li><code>name.givenName</code> and <code>name.familyName</code></li>
            <li><code>active</code></li>
            <li><code>externalId</code>: must equal the user ID this connection receives at sign-in: the OIDC <code>sub</code> claim,
              or the SAML NameID or user ID attribute you chose.</li>
          </ul>
          {groups && <p>Groups you push are created for this connection and can include only users it provisioned.</p>}
        </>
      )}
    </section>
  );
}
