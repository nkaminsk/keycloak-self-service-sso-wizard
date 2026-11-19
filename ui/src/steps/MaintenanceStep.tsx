import { ContextHelp } from "../ContextHelp";
import { oidcSourceHelp } from "../../../shared-ui/mappingSources";
import { Alert, Form, FormGroup, Title } from "@patternfly/react-core";
import type { MaintenanceEndpoint, SetupContext, TargetInspection } from "../api";
import { certificateOperationAvailable, endpointLabels, endpointsFor, type CertificateOperation, type MaintenanceData } from "../maintenance";

type Props = { context: SetupContext; target: TargetInspection; data: MaintenanceData;
  update: (patch: Partial<MaintenanceData>) => void; correcting: boolean; replaceCredential: boolean;
  errors: Record<string, string> };

const endpointExamples: Record<MaintenanceEndpoint, string> = {
  authorizationUrl: "https://idp.example.com/authorize", tokenUrl: "https://idp.example.com/token",
  userInfoUrl: "https://idp.example.com/userinfo", jwksUrl: "https://idp.example.com/jwks",
  logoutUrl: "https://idp.example.com/logout", singleSignOnServiceUrl: "https://idp.example.com/saml/sso",
  singleLogoutServiceUrl: "https://idp.example.com/saml/logout",
};

export function MaintenanceStep({ context, target, data, update, correcting, replaceCredential, errors }: Props) {
  const allowed = new Set(context.maintenanceCapabilities ?? []);
  const selected = (key: MaintenanceEndpoint) => data.selectedEndpoints.includes(key);
  const credentialEditable = !correcting || replaceCredential;
  const allowedCertificateOperations = (["ADD", "REPLACE", "RETIRE"] as const)
    .filter(operation => certificateOperationAvailable(operation, target, context));
  const pendingCertificateUnavailable = data.certificateOperation !== "" &&
    !certificateOperationAvailable(data.certificateOperation, target, context);
  return <Form className="sso-readable-form sso-native-form">
    <div className="sso-section-heading"><Title headingLevel="h2" size="lg">Update this connection</Title><ContextHelp label="tested connection updates">Tests use a hidden copy without creating users. Apply the changes after the required tests pass.</ContextHelp></div>
    <p>Choose changes to test. Your live connection stays active; account identity, username source, organization associations and routing stay fixed.</p>
    <Alert variant={target.drift || !target.enabled ? "warning" : "info"} isInline title={`Current connection: ${target.status}`}>
      {target.drift ? "The target changed since this link was issued. Ask your administrator for a new link." : `Provider: ${target.providerType.toUpperCase()}. ${target.displayName}`}
    </Alert>
    {allowed.has("DISPLAY_NAME") && <FormGroup label="Display name" fieldId="maintenance-display-name">
      <label><input type="checkbox" data-testid="maintenance-display-name-select" checked={data.displayNameSelected}
        onChange={event => update({ displayNameSelected: event.target.checked })} /> Change display name</label>
      {data.displayNameSelected && <input id="maintenance-display-name" data-testid="maintenance-display-name" placeholder="Acme single sign-on" aria-invalid={Boolean(errors.displayName)} aria-describedby={errors.displayName ? "maintenance-display-name-error" : undefined} value={data.displayName}
        onChange={event => update({ displayName: event.target.value })} />}
      {errors.displayName && <p id="maintenance-display-name-error" role="alert">{errors.displayName}</p>}
    </FormGroup>}
    {allowed.has("ENDPOINTS") && <section className="sso-form-section" aria-label="Endpoint changes"><h3>Endpoints</h3>
      <p>Enter the complete replacement URL for each selected endpoint. Current URLs are shown with their query strings hidden.</p>
      {target.providerType === "oidc" && <p>Keep each URL’s scheme, host and port. Only its path or query can change here. Ask the realm owner to add endpoints or change servers.</p>}
      {target.backchannelLogoutOwnerManaged && <p>A realm administrator manages the SAML backchannel logout URL in Keycloak.</p>}
      {endpointsFor(target).map(key => <FormGroup key={key} label={endpointLabels[key]} fieldId={`maintenance-${key}`}>
        <label><input type="checkbox" data-testid={`maintenance-${key}-select`} checked={selected(key)} onChange={event =>
          update({ selectedEndpoints: event.target.checked ? [...data.selectedEndpoints, key] : data.selectedEndpoints.filter(item => item !== key) })} /> Change {endpointLabels[key]}</label>
        {target.endpoints[key] && <p>Current URL: <code>{target.endpoints[key]}</code></p>}
        {selected(key) && data.keepEndpoints.includes(key) && <p>Leave blank to keep the complete saved draft URL.</p>}
        <input id={`maintenance-${key}`} data-testid={`maintenance-${key}`} placeholder={endpointExamples[key]} aria-invalid={Boolean(errors[key])} aria-describedby={errors[key] ? `maintenance-${key}-error` : undefined} type="url" disabled={!selected(key)}
          value={data.endpoints[key] ?? ""} onChange={event => update({ endpoints: { ...data.endpoints, [key]: event.target.value } })} />
        {errors[key] && <p id={`maintenance-${key}-error`} role="alert">{errors[key]}</p>}
      </FormGroup>)}
    </section>}
    {allowed.has("PROFILE_MAPPINGS") && <section className="sso-form-section" aria-label="Profile mappings"><h3>Profile mappings</h3>
      <p>Only selected profile fields change. Account identity and username sources stay fixed.</p>
      {target.providerType === "oidc" && <p className="sso-field-hint">{oidcSourceHelp}</p>}
      {context.mappingRules?.filter(rule => rule.target.toLowerCase() !== "username" && rule.defaultSourceByProtocol[target.providerType]).map(rule => {
        const mapper = data.mappers.find(item => item.userAttribute === rule.target);
        const source = rule.defaultSourceByProtocol[target.providerType]!;
        const active = data.selectedMapperTargets.includes(rule.target);
        return <FormGroup key={rule.id} label={`${rule.label} provider source`} fieldId={`maintenance-mapper-${rule.id}`}>
          <label><input type="checkbox" id={`maintenance-mapper-${rule.id}-select`} data-testid={`maintenance-mapper-${rule.id}-select`} aria-describedby={errors[`mapper-${rule.target}`] ? `maintenance-mapper-${rule.id}-error` : undefined} checked={active} onChange={event => {
            update({ selectedMapperTargets: event.target.checked ? [...data.selectedMapperTargets, rule.target] : data.selectedMapperTargets.filter(item => item !== rule.target),
              mappers: mapper ? data.mappers.map(item => item.userAttribute === rule.target && event.target.checked && !rule.sourceEditable
                ? { ...item, name: rule.id, sourceKind: source.kind, attributeName: source.name } : item)
                : [...data.mappers, { name: rule.id, userAttribute: rule.target, sourceKind: source.kind, attributeName: source.name }] });
          }} /> Change {rule.label} source</label>
          <p className="sso-field-hint">Provider source → Keycloak user field: <code>{mapper?.attributeName || source.name}</code> → <code>{rule.target}</code><ContextHelp label={`${rule.label} source rules`}>{rule.sourceEditable ? "Use the exact claim or SAML attribute name your provider sends." : "Your link issuer fixed this source."} The destination user field stays fixed.</ContextHelp></p>
          {active && <input id={`maintenance-mapper-${rule.id}`} data-testid={`maintenance-mapper-${rule.id}`} placeholder={source.name}
            aria-label={`${rule.label} source`} aria-invalid={Boolean(errors[`mapper-${rule.target}`])} aria-describedby={errors[`mapper-${rule.target}`] ? `maintenance-mapper-${rule.id}-error` : undefined} disabled={!rule.sourceEditable} value={mapper?.attributeName ?? source.name}
            onChange={event => update({ mappers: data.mappers.map(item => item.userAttribute === rule.target ? { ...item, name: rule.id, sourceKind: source.kind, attributeName: event.target.value } : item) })} />}
          {errors[`mapper-${rule.target}`] && <p id={`maintenance-mapper-${rule.id}-error`} role="alert">{errors[`mapper-${rule.target}`]}</p>}
        </FormGroup>;
      })}
    </section>}
    {target.providerType === "oidc" && allowed.has("CREDENTIAL_ROTATION") && !target.clientSecretRotationSupported &&
      <Alert variant="info" isInline title="Client secret changes unavailable">This connection uses an authentication method that cannot rotate a client secret here.</Alert>}
    {target.providerType === "oidc" && allowed.has("CREDENTIAL_ROTATION") && target.clientSecretRotationSupported && <FormGroup label="Client secret" fieldId="maintenance-client-secret" labelIcon={<ContextHelp label="client secret">The application password provided by your identity provider. Copy its secret value, not its ID.</ContextHelp>}>
      <label><input type="checkbox" data-testid="maintenance-secret-select" checked={data.clientSecretSelected} disabled={correcting && !replaceCredential}
        onChange={event => update({ clientSecretSelected: event.target.checked, clientSecret: "" })} /> Replace client secret</label>
      {data.clientSecretSelected && <input id="maintenance-client-secret" data-testid="maintenance-client-secret" aria-invalid={Boolean(errors.clientSecret)} aria-describedby={errors.clientSecret ? "maintenance-client-secret-error" : undefined} type="password" autoComplete="new-password"
        disabled={!credentialEditable} value={data.clientSecret} onChange={event => update({ clientSecret: event.target.value })} />}
      {correcting && !replaceCredential && <p>Stored credential is kept; choose replacement below to submit a new one.</p>}
      {errors.clientSecret && <p id="maintenance-client-secret-error" role="alert">{errors.clientSecret}</p>}
    </FormGroup>}
    {target.providerType === "saml" && (["ADD", "REPLACE", "RETIRE"] as const).some(operation => allowed.has(`CERTIFICATE_${operation}`)) && !allowedCertificateOperations.length &&
      <Alert variant="info" isInline title="Certificate changes unavailable">No permitted certificate operation applies to the current trust set. Ask your administrator for help if certificates need to change.</Alert>}
    {target.providerType === "saml" && (allowedCertificateOperations.length > 0 || pendingCertificateUnavailable) &&
      <section className="sso-form-section" aria-label="Signing certificates"><div className="sso-section-heading"><h3>Signing certificates</h3><ContextHelp label="SAML trust certificates">These public certificates verify your provider’s sign-in responses. Fingerprints identify certificates; dates show their validity. Never paste a private key.</ContextHelp></div>
        <p>Current trusted certificates:</p>
        <ul>{target.certificates.map(cert => <li key={cert.fingerprint}><code>{cert.fingerprint}</code> — {cert.status}; {new Date(cert.notBefore * 1000).toLocaleDateString()} to {new Date(cert.notAfter * 1000).toLocaleDateString()}</li>)}</ul>
        <FormGroup label="Certificate operation" fieldId="maintenance-certificate-operation">
          <select id="maintenance-certificate-operation" data-testid="maintenance-certificate-operation" value={data.certificateOperation}
            disabled={correcting && !replaceCredential} onChange={event => update({ certificateOperation: event.target.value as MaintenanceData["certificateOperation"], certificates: "" })}>
            <option value="">Do not change certificates</option>
            {allowedCertificateOperations.map(operation => <option key={operation} value={operation}>{({ ADD: "Add new certificate", REPLACE: "Replace with new certificate", RETIRE: "Retire old certificates" } as Record<CertificateOperation, string>)[operation]}</option>)}
            {pendingCertificateUnavailable && <option value={data.certificateOperation} disabled>{data.certificateOperation} — no longer available</option>}
          </select>
        </FormGroup>
        {pendingCertificateUnavailable && <Alert variant="warning" isInline title="Pending certificate operation no longer available">The target trust set changed or no longer supports this operation. Choose another permitted operation or reload the draft.</Alert>}
        {data.certificateOperation && <FormGroup label={data.certificateOperation === "RETIRE" ? "Retained existing certificates" : "New certificates"} fieldId="maintenance-certificates">
          <p>{data.certificateOperation === "ADD" ? "Paste new public certificates. Tests use only these; activation adds them to the existing trusted certificates."
            : data.certificateOperation === "REPLACE" ? "Paste new public certificates. These replace all trusted certificates for both testing and activation."
            : "Paste existing certificates to keep. All others are removed from testing and the final connection."}</p>
          <textarea id="maintenance-certificates" data-testid="maintenance-certificates" aria-invalid={Boolean(errors.certificates)} aria-describedby={errors.certificates ? "maintenance-certificates-error" : undefined} rows={7} value={data.certificates}
            disabled={!credentialEditable} onChange={event => update({ certificates: event.target.value })} />
          {correcting && !replaceCredential && <p>The saved selection is kept. Choose replacement below to edit certificates.</p>}
          {errors.certificates && <p id="maintenance-certificates-error" role="alert">{errors.certificates}</p>}
        </FormGroup>}
      </section>}
    {errors.maintenance && <p role="alert">{errors.maintenance}</p>}
  </Form>;
}
