import { ContextHelp } from "../ContextHelp";
import { Button, Checkbox, FileUpload, Form, FormGroup, FormSelect, FormSelectOption, FormHelperText, HelperText, HelperTextItem, TextArea, TextInput, Title, type FileUploadProps } from "@patternfly/react-core";
import { useState } from "react";
import type { StepProps } from "./StepProps";
import { samlMetadataRequiresRequestSigning } from "../wizard";

const ErrorText = ({ message, id }: { message?: string; id: string }) => message ? <FormHelperText><HelperText><HelperTextItem id={id} variant="error">{message}</HelperTextItem></HelperText></FormHelperText> : null;
const AccessibleFileUpload = (props: FileUploadProps) => <FileUpload {...props} hideDefaultPreview>
  <TextArea id={props.id} aria-label={props["aria-label"]} aria-describedby={props["aria-describedby"]} value={String(props.value ?? "")} validated={props.validated} onChange={props.onTextChange} isDisabled={props.isDisabled} readOnly={props.isReadOnly} isRequired={props.isRequired} />
</FileUpload>;

export const MetadataStep = ({ context, data, update, errors, correcting, replaceCredential, onReplaceCredentialChange, metadataMode, metadataSource, metadataUrl, setMetadataMode, setMetadataSource, setMetadataUrl }: StepProps) => {
  const [metadataFilename, setMetadataFilename] = useState("");
  const [certFilename, setCertFilename] = useState("");
  const oidc = data.providerType === "oidc";
  const isRotation = context.purpose === "ROTATE_CREDENTIALS";
  const signingRequired = !oidc && (data.requestSigningRequired || samlMetadataRequiresRequestSigning(data.metadataXml));
  const methods = (context.allowedOidcAuthMethods?.length ? context.allowedOidcAuthMethods : ["client_secret_post", "client_secret_basic"]).filter(method => method !== "private_key_jwt");
  const automatic = metadataMode !== "manual" && !correcting;
  const endpointsInAdvanced = Boolean(oidc && correcting);
  const documentSource = metadataSource === "document";
  const keepingSecret = Boolean(correcting && !replaceCredential);
  const field = (key: "issuer" | "authorizationUrl" | "tokenUrl" | "userInfoUrl" | "jwksUrl" | "clientId" | "clientSecret" | "entityId" | "ssoUrl" | "sloUrl", id: string, label: string, required = false) => <FormGroup key={key} label={label} fieldId={id} isRequired={required} labelIcon={key === "clientId" ? <ContextHelp label="client ID">The application identifier assigned by your identity provider.</ContextHelp> : key === "clientSecret" ? <ContextHelp label="client secret">The application password provided by your identity provider. Copy the secret value, not its name or ID.</ContextHelp> : undefined}>
    <TextInput id={id} data-testid={id} value={data[key]} type={key === "clientSecret" ? "password" : "text"} isDisabled={key === "clientSecret" && keepingSecret} placeholder={key === "clientSecret" && keepingSecret ? "Saved secret is kept" : undefined} isRequired={required && !(key === "clientSecret" && keepingSecret)} aria-required={required && !(key === "clientSecret" && keepingSecret)} aria-describedby={errors[key] ? `${id}-error` : undefined} validated={errors[key] ? "error" : "default"} onChange={(_event, value) => update({ [key]: value })} />
    <ErrorText id={`${id}-error`} message={errors[key]} />
  </FormGroup>;
  const certificate = <FormGroup label="Signing certificate" fieldId="signing-certificate" isRequired={isRotation || !data.metadataXml.trim()} labelIcon={<ContextHelp label="SAML signing certificate">Your identity provider's public certificate verifies its sign-in responses. Use the public certificate, never a private key.</ContextHelp>}>
    <AccessibleFileUpload id="signing-certificate" data-testid="signing-certificate" type="text" value={data.signingCertificate} filename={certFilename} filenamePlaceholder="Upload or paste a public certificate (PEM)" browseButtonText="Upload" allowEditingUploadedText isRequired={isRotation || !data.metadataXml.trim()} aria-describedby={errors.signingCertificate ? "signing-certificate-error" : undefined} validated={errors.signingCertificate ? "error" : "default"} onFileInputChange={(_event, file) => setCertFilename(file.name)} onDataChange={(_event, value) => update({ signingCertificate: value })} onTextChange={(_event, value) => update({ signingCertificate: value })} onClearClick={() => { setCertFilename(""); update({ signingCertificate: "" }); }} />
    <ErrorText id="signing-certificate-error" message={errors.signingCertificate} />
  </FormGroup>;

  const endpoints = <fieldset className="sso-form-section"><legend>{oidc ? "OIDC endpoints" : "SAML endpoints and trust"}</legend>
    {oidc ? <>
      {field("issuer", "issuer", "Issuer", !data.metadataXml.trim())}
      {field("authorizationUrl", "authorization-url", "Authorization URL", !data.metadataXml.trim())}
      {field("tokenUrl", "token-url", "Token URL", !data.metadataXml.trim())}
      {field("jwksUrl", "jwks-url", "JWKS URL", !data.metadataXml.trim())}
      {field("userInfoUrl", "userinfo-url", "User info URL (optional)")}
    </> : <>
      {field("entityId", "entity-id", "IdP entity ID / issuer", !data.metadataXml.trim())}
      {field("ssoUrl", "sso-url", "Single sign-on service URL", !data.metadataXml.trim())}
      {(!correcting || replaceCredential) && certificate}
    </>}
  </fieldset>;

  if (isRotation) return <Form className="sso-readable-form">
    <Title headingLevel="h2" size="lg">Replacement {oidc ? "client secret" : "signing certificate"}</Title>
    <p>{oidc ? "Enter the new application password from your identity provider." : "Upload or paste your identity provider's new public signing certificate."}</p>
    {oidc ? field("clientSecret", "client-secret", "Client secret", !keepingSecret) : correcting && !replaceCredential ? <p>The stored certificate will be kept. Its value cannot be viewed.</p> : certificate}
  </Form>;

  return <Form className="sso-readable-form">
    <div className="sso-section-heading"><Title headingLevel="h2" size="lg">Configure connection</Title><ContextHelp label="identity provider metadata">Use the OpenID configuration URL or SAML metadata URL published by your identity provider. For private providers, upload or paste a document or enter settings manually.</ContextHelp></div>
    {!correcting && <div role="group" aria-label="Configuration method" className="sso-mode-switch">
      <Button variant={automatic ? "primary" : "secondary"} data-testid="metadata-mode-automatic" aria-pressed={automatic} onClick={() => setMetadataMode?.("automatic")}>Automatic</Button>
      <Button variant={!automatic ? "primary" : "secondary"} data-testid="metadata-mode-manual" aria-pressed={!automatic} onClick={() => setMetadataMode?.("manual")}>{oidc ? "Manual (advanced)" : "Manual"}</Button>
    </div>}
    {oidc && !automatic && !correcting && <p>Enter the endpoints below, or switch to Automatic to import your provider's discovery document.</p>}
    {automatic && <>
      <p>Import your provider's {oidc ? "OpenID configuration" : "SAML metadata"} when you continue.</p>
      {!documentSource && <FormGroup label={oidc ? "OpenID configuration URL" : "SAML metadata URL"} fieldId="metadata-url" isRequired>
        <TextInput id="metadata-url" data-testid="metadata-url" value={metadataUrl ?? ""} isRequired aria-required="true" aria-describedby={errors.metadataUrl ? "metadata-url-error" : undefined} validated={errors.metadataUrl ? "error" : "default"} placeholder={oidc ? "https://idp.example/.well-known/openid-configuration" : "https://idp.example/saml/metadata"} onChange={(_event, value) => setMetadataUrl?.(value)} />
        <ErrorText id="metadata-url-error" message={errors.metadataUrl} />
      </FormGroup>}
      {<Button variant="link" data-testid="metadata-source-document" onClick={() => setMetadataSource?.(documentSource ? "url" : "document")}>{documentSource ? "Use a metadata URL" : "Upload or paste a document instead"}</Button>}
      {documentSource && (!correcting || replaceCredential || oidc) && <FormGroup label={oidc ? "OIDC discovery document" : "SAML metadata"} fieldId="metadata-xml" isRequired>
        <AccessibleFileUpload id="metadata-xml" data-testid="metadata-xml" type="text" value={data.metadataXml} filename={metadataFilename} filenamePlaceholder={oidc ? "Upload or paste discovery JSON" : "Upload or paste metadata XML"} browseButtonText="Upload" allowEditingUploadedText isRequired aria-describedby={errors.metadataXml ? "metadata-xml-error" : undefined} validated={errors.metadataXml ? "error" : "default"} onFileInputChange={(_event, file) => setMetadataFilename(file.name)} onDataChange={(_event, value) => update({ metadataXml: value })} onTextChange={(_event, value) => update({ metadataXml: value })} onClearClick={() => { setMetadataFilename(""); update({ metadataXml: "" }); }} />
        <ErrorText id="metadata-xml-error" message={errors.metadataXml} />
      </FormGroup>}
    </>}
    {!automatic && !endpointsInAdvanced && endpoints}
    {oidc && <fieldset className="sso-form-section"><legend>Application credentials</legend>
      <p>Authorization Code flow. This server exchanges the code and keeps application credentials private.</p>
      {field("clientId", "client-id", "Client ID", true)}
      {field("clientSecret", "client-secret", "Client secret", !keepingSecret)}
      {correcting && <Checkbox id="replace-client-secret" label="Replace saved client secret" isChecked={Boolean(replaceCredential)} onChange={(_event, checked) => onReplaceCredentialChange?.(checked)} />}
    </fieldset>}
    <details className="sso-advanced" open={Boolean(errors.sloUrl || errors.clientAuthMethod || endpointsInAdvanced && (errors.issuer || errors.authorizationUrl || errors.tokenUrl || errors.jwksUrl || errors.userInfoUrl)) || undefined}><summary data-testid="advanced-settings">Advanced</summary>
      {endpointsInAdvanced && endpoints}
      {oidc ? <>
        <FormGroup label="Client authentication" fieldId="client-auth-method" labelIcon={<ContextHelp label="OIDC client authentication">Match your provider's application setting. Use the application secret with the method configured by your provider.</ContextHelp>}>
          <p className="sso-field-hint" id="client-auth-method-description">Choose the method configured for this application at your identity provider.</p>
          <FormSelect id="client-auth-method" data-testid="client-auth-method" validated={errors.clientAuthMethod ? "error" : "default"} aria-describedby={`client-auth-method-description${errors.clientAuthMethod ? " client-auth-method-error" : ""}`} value={data.clientAuthMethod} onChange={(_event, value) => update({ clientAuthMethod: value as typeof data.clientAuthMethod, clientSecret: "" })}>{methods.map(method => <FormSelectOption key={method} value={method} label={method.replaceAll("_", " ")} />)}</FormSelect>
          <ErrorText id="client-auth-method-error" message={errors.clientAuthMethod} />
        </FormGroup>
        {data.clientAuthMethod === "client_secret_jwt" && <FormGroup label="JWT assertion audience" fieldId="jwt-audience"><FormSelect id="jwt-audience" data-testid="jwt-audience" value={data.jwtAudience} onChange={(_event, value) => update({ jwtAudience: value as typeof data.jwtAudience })}><FormSelectOption value="TOKEN_ENDPOINT" label="Token endpoint (recommended)" /><FormSelectOption value="ISSUER" label="Issuer, if your provider requires it" /></FormSelect></FormGroup>}
      </> : <>
        {field("sloUrl", "slo-url", "Single logout service URL (optional)")}
        <FormGroup fieldId="sign-authn-requests"><Checkbox id="sign-authn-requests" data-testid="sign-authn-requests" label="Sign authentication requests" aria-describedby="request-signing-description" isChecked={data.signAuthnRequests || signingRequired} isDisabled={signingRequired} onChange={(_event, checked) => update({ signAuthnRequests: checked })} /><p id="request-signing-description">{signingRequired && "Your metadata requires signed requests. "}Register the public certificate from the SP metadata in Test with your provider.<ContextHelp label="request signing">Keycloak signs requests with its realm key using RSA-SHA256. Its private key stays in Keycloak.</ContextHelp></p></FormGroup>
        <FormGroup label="Authentication request binding" fieldId="request-binding"><FormSelect id="request-binding" data-testid="request-binding" value={data.requestBinding ?? ""} onChange={(_event, value) => update({ requestBinding: (value || undefined) as typeof data.requestBinding })}><FormSelectOption value="" label="Use metadata or default (Redirect)" /><FormSelectOption value="HTTP_REDIRECT" label="HTTP Redirect" /><FormSelectOption value="HTTP_POST" label="HTTP POST" /></FormSelect></FormGroup>
      </>}
    </details>
  </Form>;
};
