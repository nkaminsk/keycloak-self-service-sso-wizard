import { ContextHelp } from "../ContextHelp";
import { oidcSourceHelp } from "../../../shared-ui/mappingSources";
import { useEffect, useState } from "react";
import { Button, FormGroup, FormSelect, FormSelectOption, Stack, StackItem, TextInput, Title } from "@patternfly/react-core";
import { MinusCircleIcon, PlusCircleIcon } from "@patternfly/react-icons";
import type { DraftMapper } from "../api";
import type { StepProps } from "./StepProps";
import { PERSISTENT_NAME_ID, TRANSIENT_NAME_ID, type SamlPrincipalType } from "../wizard";

export const MappersStep = ({ context, data, update, errors }: StepProps) => {
  const oidc = data.providerType === "oidc";
  const [pendingTarget, setPendingTarget] = useState("");
  const [focusRequest, setFocusRequest] = useState<{ id: string }>();
  const approvedRules = context?.mappingRules?.filter(rule => rule.defaultSourceByProtocol[data.providerType]) ?? [];
  const availableRules = approvedRules.filter(rule => !data.mappers.some(mapper => mapper.userAttribute === rule.target));
  const pendingRule = availableRules.find(rule => rule.target === pendingTarget);
  useEffect(() => {
    if (focusRequest) document.getElementById(focusRequest.id)?.focus();
  }, [focusRequest]);
  const setMapper = (index: number, patch: Partial<DraftMapper>) => update({ mappers: data.mappers.map((mapper, i) => i === index ? { ...mapper, ...patch } : mapper) });
  const error = (key: string, id: string) => errors[key] && <p className="sso-field-error" id={id}>{errors[key]}</p>;
  return <Stack hasGutter className="sso-readable-form">
    <StackItem>
      <div className="sso-section-heading"><Title headingLevel="h2" size="lg">Map claims</Title><ContextHelp label="mapping sources and targets">A source is the exact claim or attribute your provider sends. The destination is the Keycloak user field that receives it. Add or remove optional mappings for this connection using fields approved by your link issuer. Required mappings stay included; sources can change only when your issuer allows it. {oidc ? "Keycloak also imports standard OIDC profile claims automatically." : "Use your provider’s exact attribute names."}</ContextHelp></div>
    </StackItem>
    <StackItem>
      <div className="sso-section-heading"><Title headingLevel="h3" size="md">Identify returning users</Title><ContextHelp label="user identity source">{oidc ? "OIDC identifies accounts with the subject (sub) claim. Profile mappings cannot replace it." : "Use a stable NameID or a stable SAML attribute. A transient NameID changes between sign-ins and cannot identify returning users."}</ContextHelp></div>
      <p id="identity-source-guidance">{oidc ? "Use a stable identifier, unique to each account across sign-ins." : "Choose a stable identifier, unique to each account across sign-ins."}</p>
      {oidc ? <p>OIDC uses the <code>sub</code> claim as the account identifier. Test both sign-ins with the same identity-provider account.</p> : <>
        <FormGroup label="User identity source" fieldId="principal-type">
          <FormSelect id="principal-type" aria-label="User identity source" aria-describedby="identity-source-guidance" value={data.principalType} onChange={(_event, value) => update({ principalType: value as SamlPrincipalType, principalAttribute: "" })}>
            <FormSelectOption value="SUBJECT" label="Subject NameID (recommended when stable)" /><FormSelectOption value="ATTRIBUTE" label="SAML attribute by name" /><FormSelectOption value="FRIENDLY_ATTRIBUTE" label="SAML attribute by friendly name" />
          </FormSelect>
        </FormGroup>
        {data.principalType !== "SUBJECT" && <FormGroup label={data.principalType === "ATTRIBUTE" ? "Attribute name" : "Attribute friendly name"} fieldId="principal-attribute" isRequired>
          <TextInput id="principal-attribute" isRequired aria-required="true" aria-label="Identity attribute" aria-describedby={`principal-attribute-helper${errors.principalAttribute ? " principal-attribute-error" : ""}`} aria-invalid={Boolean(errors.principalAttribute)} value={data.principalAttribute} placeholder={data.principalType === "ATTRIBUTE" ? "urn:example:immutable-user-id" : "employeeId"} validated={errors.principalAttribute ? "error" : "default"} onChange={(_event, value) => update({ principalAttribute: value })} />
          <p className="sso-field-hint" id="principal-attribute-helper">Use the exact, case-sensitive name of a stable ID. Email and usernames can change.</p>{error("principalAttribute", "principal-attribute-error")}
        </FormGroup>}
        <FormGroup label="Requested NameID format" fieldId="nameid-format">
          <FormSelect id="nameid-format" aria-label="Requested NameID format" aria-describedby={`nameid-format-helper${errors.nameIdPolicyFormat ? " nameid-format-error" : ""}`} aria-invalid={Boolean(errors.nameIdPolicyFormat)} value={data.nameIdPolicyFormat} validated={errors.nameIdPolicyFormat ? "error" : "default"} onChange={(_event, value) => update({ nameIdPolicyFormat: value })}>
            <FormSelectOption value="" label="Use metadata format, or persistent by default" /><FormSelectOption value={PERSISTENT_NAME_ID} label="Persistent" /><FormSelectOption value="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" label="Unspecified" /><FormSelectOption value="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" label="Email address" /><FormSelectOption value={TRANSIENT_NAME_ID} label="Transient (requires a stable identity attribute)" />
          </FormSelect><p className="sso-field-hint" id="nameid-format-helper">Tests check the identifier your provider returns, even if it differs from the requested format.</p>{error("nameIdPolicyFormat", "nameid-format-error")}
        </FormGroup>
      </>}
    </StackItem>
    <StackItem><p>Profile mappings do not change the account identifier.</p><div className="sso-section-heading"><Title headingLevel="h3" size="md">Copy profile details</Title><ContextHelp label="profile fields">Email may support account linking and organization membership under Keycloak policy. Names are used for display. These mappings do not change the account identifier.</ContextHelp></div>
    </StackItem>
    {oidc && <StackItem><p className="sso-field-hint">{oidcSourceHelp}</p></StackItem>}
    {context?.mappingRules ? <>{context.mappingRules.filter(rule => rule.required || data.mappers.some(mapper => mapper.userAttribute === rule.target)).map(rule => {
      const index = data.mappers.findIndex(mapper => mapper.userAttribute === rule.target);
      const selected = data.mappers[index];
      const source = rule.defaultSourceByProtocol[data.providerType];
      const message = errors[`rule-${rule.id}`] ?? errors[`mapper-${index}`];
      const errorId = `rule-${rule.id}-error`;
      return <StackItem key={rule.id}><section className="sso-record sso-mapping-row" aria-label={`${rule.label} mapping`}>
        <div className="sso-section-heading"><Title headingLevel="h4" size="md">{rule.label} mapping{rule.required && <span aria-hidden="true"> *</span>}</Title><ContextHelp label={`${rule.label} mapping rules`}>{rule.required ? "This mapping is required and cannot be omitted. " : "This mapping is optional. "}{rule.sourceEditable ? "You may edit the provider source. " : "Your link issuer fixed the provider source. "}The destination user field is fixed. Use the exact {source?.kind === "SAML_ATTRIBUTE_FRIENDLY_NAME" ? "SAML friendly name" : "claim or attribute name"} your provider sends. Tests check required sources and the number of values. Open Test details to inspect the returned claims.</ContextHelp>
          {!rule.required && <Button variant="link" className="sso-remove-mapping" aria-label={`Remove ${rule.label} mapping`} icon={<MinusCircleIcon />} onClick={() => {
            update({ mappers: data.mappers.filter(mapper => mapper.userAttribute !== rule.target) });
            setPendingTarget(rule.target); setFocusRequest({ id: "add-mapping-field" });
          }}>Remove</Button>}
        </div>
        <div className="sso-mapping-grid">
          <FormGroup label={`Provider source (${oidc ? "claim" : "SAML attribute"})`} fieldId={`rule-${rule.id}`} isRequired={rule.required}>
            <TextInput id={`rule-${rule.id}`} isRequired={rule.required} aria-required={rule.required} aria-label={`${rule.label} source`} aria-describedby={message ? errorId : undefined} aria-invalid={Boolean(message)} validated={message ? "error" : "default"} value={selected?.attributeName ?? ""} isDisabled={!selected && !rule.required || !rule.sourceEditable} placeholder={source?.name} onChange={(_event, value) => selected ? setMapper(index, { attributeName: value }) : update({ mappers: [...data.mappers, { name: rule.label, userAttribute: rule.target, attributeName: value, sourceKind: source?.kind }] })} />
          </FormGroup><span aria-hidden="true">→</span><div className="pf-v5-c-form__group"><span id={`rule-${rule.id}-target-label`} className="pf-v5-c-form__label">Keycloak user field</span><output id={`rule-${rule.id}-target`} className="sso-mapping-target" aria-labelledby={`rule-${rule.id}-target-label`} tabIndex={-1}><code>{rule.target}</code></output></div>
        </div>{message && <p className="sso-field-error" id={errorId}>{message}</p>}
      </section></StackItem>;
    })}
      <StackItem><div className="sso-mapping-picker">
        <FormGroup label="Approved Keycloak user field" fieldId="add-mapping-field" labelIcon={<ContextHelp label="approved mapping fields">Profiles supply default and required mappings. Extra custom fields are approved in realm settings and saved with this invitation. Ask your issuer for a new invitation to access other approved fields. Removing a mapping does not erase saved user values. Keycloak may still import standard OIDC profile claims automatically.</ContextHelp>}>
          <FormSelect id="add-mapping-field" aria-label="Approved Keycloak user field" value={pendingRule?.target ?? ""} isDisabled={!availableRules.length} onChange={(_event, value) => setPendingTarget(value)}>
            <FormSelectOption value="" label={availableRules.length ? "Choose a field" : approvedRules.length ? "All approved fields are included" : "No fields approved for this protocol"} />
            {availableRules.map(rule => <FormSelectOption key={rule.id} value={rule.target} label={rule.label === rule.target ? rule.target : `${rule.label} (${rule.target})`} />)}
          </FormSelect>
        </FormGroup>
        <Button variant="secondary" icon={<PlusCircleIcon />} data-testid="add-mapper" isDisabled={!pendingRule || data.mappers.length >= 32} onClick={() => {
          const source = pendingRule?.defaultSourceByProtocol[data.providerType];
          if (!pendingRule || !source || data.mappers.length >= 32) return;
          update({ mappers: [...data.mappers, { name: pendingRule.label, userAttribute: pendingRule.target, attributeName: source.name, sourceKind: source.kind }] });
          setPendingTarget(""); setFocusRequest({ id: `rule-${pendingRule.id}${pendingRule.sourceEditable ? "" : "-target"}` });
        }}>Add mapping</Button>
      </div></StackItem>
    </> : <>
      {data.mappers.map((mapper, index) => <StackItem key={index}><section aria-label={`Mapping ${index + 1}`}>
        <div className="sso-mapping-grid">
          <FormGroup label={`Provider source (${oidc ? "claim" : "SAML attribute"})`} fieldId={`mapper-${index}-attribute`}>
            <TextInput aria-label={oidc ? "Token claim" : "SAML attribute name or friendly name"} placeholder={oidc ? "mail" : "emailAddress"} id={`mapper-${index}-attribute`} aria-describedby={`mapper-${index}-hint${errors[`mapper-${index}`] ? ` mapper-${index}-error` : ""}`} aria-invalid={Boolean(errors[`mapper-${index}`])} validated={errors[`mapper-${index}`] ? "error" : "default"} data-testid={`mapper-attribute-${index}`} value={mapper.attributeName} onChange={(_event, value) => setMapper(index, { attributeName: value })} />
          </FormGroup><span aria-hidden="true">→</span><FormGroup label="Keycloak user field" fieldId={`mapper-${index}-user`}>
            <TextInput aria-label="User field" placeholder="email" list="profile-user-fields" id={`mapper-${index}-user`} aria-describedby={`mapper-${index}-hint${errors[`mapper-${index}`] ? ` mapper-${index}-error` : ""}`} aria-invalid={Boolean(errors[`mapper-${index}`])} validated={errors[`mapper-${index}`] ? "error" : "default"} data-testid={`mapper-user-${index}`} value={mapper.userAttribute} onChange={(_event, value) => setMapper(index, { userAttribute: value })} />
          </FormGroup>
        </div><p className="sso-field-hint" id={`mapper-${index}-hint`}>Example: <code>{oidc ? "mail" : "emailAddress"}</code> → <code>email</code>.{!oidc && " SAML source names may be attribute names, claim URIs or friendly names."}</p>{error(`mapper-${index}`, `mapper-${index}-error`)}
        <Button variant="link" aria-label="Remove mapping" icon={<MinusCircleIcon />} onClick={() => update({ mappers: data.mappers.filter((_, i) => i !== index) })}>Remove mapping</Button>
      </section></StackItem>)}
      <StackItem><datalist id="profile-user-fields">{["email", "firstName", "lastName", "username"].map(field => <option key={field} value={field} />)}</datalist><p>Use <code>email</code>, <code>firstName</code>, <code>lastName</code> or <code>username</code>. Custom fields require realm approval saved in a new invitation.<ContextHelp label="custom user fields">Ask your realm administrator to approve custom fields, then issue a new invitation. A username mapping changes the local sign-in name, not the account identifier.</ContextHelp></p>
        <Button variant="link" icon={<PlusCircleIcon />} data-testid="add-mapper" onClick={() => update({ mappers: [...data.mappers, { name: "", attributeName: "", userAttribute: "" }] })}>Add mapping</Button>
      </StackItem>
    </>}
  </Stack>;
};
