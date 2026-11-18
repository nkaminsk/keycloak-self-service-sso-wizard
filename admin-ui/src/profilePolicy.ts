import { completionUrlError, plainText, type FieldErrors } from "./ownerValidation";
import { validMappingSource } from "../../shared-ui/mappingSources";
import type { MappingRule, SetupPolicy } from "./types";

const mapping = (id: string, label: string, oidc: string): MappingRule => ({
  id, label, target: id, required: false, sourceEditable: true,
  defaultSourceByProtocol: {
    oidc: { kind: "OIDC_CLAIM", name: oidc },
    saml: { kind: "SAML_ATTRIBUTE_NAME", name: id },
  },
});

export function newCustomMapping(mappings: readonly MappingRule[]): MappingRule {
  const usedNames = new Set(mappings.flatMap(rule => [rule.id, rule.target]));
  let suffix = mappings.length + 1;
  while (usedNames.has(`custom${suffix}`)) suffix++;
  return {
    id: `custom${suffix}`, label: "Custom attribute", target: `custom${suffix}`,
    required: false, sourceEditable: true,
    defaultSourceByProtocol: {
      oidc: { kind: "OIDC_CLAIM", name: "custom" },
      saml: { kind: "SAML_ATTRIBUTE_NAME", name: "custom" },
    },
  };
}

export function blankPolicy(): SetupPolicy {
  return {
    schemaVersion: 1, allowedProtocols: ["saml", "oidc"],
    allowedProviderIds: ["generic-saml", "generic-oidc"],
    allowedOidcAuthMethods: ["client_secret_post", "client_secret_basic"],
    defaultTtlSeconds: 604800, maxTtlSeconds: 2592000,
    requireTwoSuccessfulTests: false, allowDraftCorrections: true,
    mappings: [mapping("email", "Email", "email"), mapping("firstName", "First name", "given_name"), mapping("lastName", "Last name", "family_name")],
    branding: { name: "Identity provider setup", logoAssetId: null, accent: "#006D77" },
    completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
    domains: { verificationRequired: false, routingPublicationAllowed: false },
  };
}

const protectedTargets = new Set(["id", "enabled", "emailverified", "usernameverified", "password", "otp", "totp", "requiredactions", "notbefore", "createdtimestamp", "federationlink", "serviceaccountclientid", "ldapid", "entryuuid", "externalid", "active"]);
export function policyFieldErrors(policy: SetupPolicy, origins?: string[]): FieldErrors {
  const errors: FieldErrors = {};
  if (!policy.allowedProtocols.length) errors["profile-protocols"] = "Select at least one protocol.";
  if (policy.allowedProtocols.includes("oidc") && !policy.allowedOidcAuthMethods.length) errors["profile-auth"] = "Select an OIDC authentication method.";
  if (!Number.isInteger(policy.defaultTtlSeconds) || policy.defaultTtlSeconds < 1 || policy.defaultTtlSeconds > 2592000) errors["profile-default-ttl"] = "Default link lifetime must be between 1 second and 30 days.";
  if (!Number.isInteger(policy.maxTtlSeconds) || policy.maxTtlSeconds < 1 || policy.maxTtlSeconds < policy.defaultTtlSeconds || policy.maxTtlSeconds > 2592000) errors["profile-max-ttl"] = "Maximum link lifetime must be at least the default and no more than 30 days.";
  if (policy.domains.routingPublicationAllowed && !policy.domains.verificationRequired) errors["profile-domains"] = "Routing publication requires domain verification.";
  if (policy.maintenanceCapabilities.length && !policy.requireTwoSuccessfulTests) errors["profile-maintenance"] = "Maintenance requires two successful sign-in tests.";
  if (policy.mappings.length > 32) errors["profile-mappings"] = "At most 32 mappings are allowed.";
  const ids = new Set<string>(); const targets = new Set<string>();
  policy.mappings.forEach((rule, index) => {
    const prefix = `mapping-${index}`;
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(rule.id)) errors[`${prefix}-id`] = "Mapping ID must start with a letter and contain at most 64 letters, digits, underscores or hyphens.";
    if (!plainText(rule.label, 80)) errors[`${prefix}-label`] = "Recipient label must contain 1 to 80 characters without markup or control characters.";
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,127}$/.test(rule.target)) errors[`${prefix}-target`] = "Mapping target must start with a letter and contain at most 128 letters, digits, dots, underscores or hyphens.";
    const target = rule.target.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (protectedTargets.has(target) || ["credential", "role", "group", "organization", "broker", "federatedidentity"].some(term => target.includes(term)) || ["kc", "keycloak", "illimite", "unified", "internal", "managedidentity", "attributes"].some(prefix => target.startsWith(prefix))) errors[`${prefix}-target`] = "Mapping target is protected. Choose an allowed Keycloak user field.";
    if (ids.has(rule.id)) errors[`${prefix}-id`] = "Mapping IDs must be unique.";
    if (targets.has(rule.target)) errors[`${prefix}-target`] = "Mapping targets must be unique.";
    ids.add(rule.id); targets.add(rule.target);
    for (const protocol of ["oidc", "saml"] as const) {
      const source = rule.defaultSourceByProtocol[protocol];
      if ((source && (!validMappingSource(protocol, source.name) || (protocol === "oidc") !== (source.kind === "OIDC_CLAIM"))) || (!source && rule.required && policy.allowedProtocols.includes(protocol))) errors[`${prefix}-${protocol}`] = `${protocol.toUpperCase()} source must contain 1 to 256 characters without markup, control characters or template expressions.`;
      if (rule.target === "username" && source?.kind === "SAML_ATTRIBUTE_FRIENDLY_NAME") errors[`${prefix}-${protocol}`] = "Username requires the SAML attribute name, not a friendly name.";
    }
  });
  if (!plainText(policy.branding.name, 80)) errors["profile-brand-name"] = "Brand name must contain 1 to 80 characters without markup or control characters.";
  if (!/^#[a-f0-9]{6}$/i.test(policy.branding.accent)) errors["profile-accent"] = "Accent and button color must be a six-digit hex color, for example #006D77.";
  if (policy.branding.headerColor != null && !/^#[a-f0-9]{6}$/i.test(policy.branding.headerColor)) errors["profile-header-color"] = "Header color must be a six-digit hex color, for example #26292C.";
  if (policy.branding.welcomeHeading?.trim() && !plainText(policy.branding.welcomeHeading, 80)) errors["profile-welcome-heading"] = "Use up to 80 characters without markup or control characters.";
  if (policy.branding.welcomeText?.trim() && (policy.branding.welcomeText.length > 500 || !plainText(policy.branding.welcomeText.replace(/\r?\n/g, ""), 500))) errors["profile-welcome-text"] = "Use up to 500 characters of plain text. Line breaks are allowed.";
  const introduction = policy.branding.introduction;
  if (introduction && (introduction.length > 2000 || [...introduction].some(character =>
    (character < " " && character !== "\n") || character === "\u007f" || character === "<" || character === ">"))) {
    errors["profile-introduction"] = "Use up to 2,000 characters of plain text. Line breaks are allowed.";
  }
  for (const key of ["supportUrl", "returnUrl"] as const) if (policy.completion[key] !== null) errors[`profile-${key}`] = completionUrlError(policy.completion[key]!, origins);
  return errors;
}
export function validatePolicyDraft(policy: SetupPolicy): string | undefined {
  return Object.values(policyFieldErrors(policy)).find(Boolean);
}
