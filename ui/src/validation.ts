import type { ProbeResult, SetupContext } from "./api";
import { TRANSIENT_NAME_ID, type WizardData } from "./wizard";

export type FieldErrors = Record<string, string>;

export const isBlank = (value?: string): boolean =>
  !value || value.trim().length === 0;

export const hasErrors = (errors: FieldErrors): boolean =>
  Object.keys(errors).length > 0;

/** Mirrors the public evidence needed by strict links; the server authorizes activation independently. */
export function isStrictProbeConfirmed(result?: ProbeResult, now = Math.floor(Date.now() / 1000)): boolean {
  return result?.available === true &&
    result.run === 2 &&
    result.verdict === "STABLE_CONFIRMED" &&
    result.subjectStable === true &&
    result.sameUser !== false &&
    typeof result.recordedAt === "number" &&
    now - result.recordedAt < 900;
}

export function isValidHttpUrl(value: string): boolean {
  const text = value.trim();
  if (!/^https?:\/\/[^/?#]/i.test(text) || text.length > 2048 || /[^\x21-\x7e]|[<>"{}|\\^`]/.test(text) || /%(?![0-9a-f]{2})/i.test(text)) return false;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return false;
  }
  return (url.protocol === "http:" || url.protocol === "https:") && Boolean(url.hostname) &&
    !url.username && !url.password && !text.includes("#") && url.port !== "0";
}

/** Accepts a PEM certificate block or its raw base64 body. */
export function isLikelyCertificate(value: string): boolean {
  const trimmed = value.trim();
  if (value.length > 64 * 1024) return false;
  const pem = /^-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)\s*-----END CERTIFICATE-----$/.exec(trimmed);
  const compact = (pem?.[1] ?? trimmed).replace(/\s+/g, "");
  // Encoding only. The server parses X.509 and enforces its certificate policy.
  return compact.length > 0 && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==)?|[A-Za-z0-9+/]{3}=?)?$/.test(compact);
}

/** A light check that the text looks like SAML metadata (an EntityDescriptor document). */
export function isLikelySamlMetadata(value: string): boolean {
  if (new TextEncoder().encode(value).length > 128 * 1024 || /<!DOCTYPE/i.test(value)) return false;
  const document = new DOMParser().parseFromString(value, "application/xml");
  const root = document.documentElement;
  const namespace = "urn:oasis:names:tc:SAML:2.0:metadata";
  if (document.querySelector("parsererror") || root.localName !== "EntityDescriptor" || root.namespaceURI !== namespace ||
    !root.getAttribute("entityID")?.trim() || root.getAttribute("entityID")!.length > 2048) return false;
  const descriptors = root.getElementsByTagNameNS(namespace, "IDPSSODescriptor");
  if (descriptors.length !== 1) return false;
  const descriptor = descriptors[0];
  if (descriptor.hasAttribute("WantAuthnRequestsSigned") &&
    !["true", "false", "1", "0"].includes(descriptor.getAttribute("WantAuthnRequestsSigned")!.trim())) return false;
  const endpoints = [...descriptor.getElementsByTagNameNS(namespace, "SingleSignOnService")];
  const supported = endpoints.filter(endpoint => ["urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"].includes(endpoint.getAttribute("Binding") ?? ""));
  const certificates = [...descriptor.getElementsByTagNameNS(namespace, "KeyDescriptor")]
    .filter(key => !key.getAttribute("use") || key.getAttribute("use") === "signing")
    .flatMap(key => [...key.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "X509Certificate")]);
  return supported.length > 0 && endpoints.every(endpoint => Boolean(endpoint.getAttribute("Binding"))) &&
    supported.every(endpoint => isValidHttpUrl(endpoint.getAttribute("Location") ?? "")) &&
    certificates.length > 0 && certificates.every(certificate => isLikelyCertificate(certificate.textContent ?? ""));
}

/** Syntax and endpoint fields required by this application's existing OIDC create contract. */
export function isLikelyOidcDiscovery(value: string): boolean {
  if (new TextEncoder().encode(value).length > 64 * 1024) return false;
  try {
    const document = JSON.parse(value) as Record<string, unknown>;
    if (!document || Array.isArray(document) || typeof document !== "object") return false;
    return ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"].every(field =>
      typeof document[field] === "string" && isValidHttpUrl(document[field])) &&
      (document.userinfo_endpoint == null || document.userinfo_endpoint === "" || typeof document.userinfo_endpoint === "string" && isValidHttpUrl(document.userinfo_endpoint));
  } catch { return false; }
}

const INVALID_URL = "Enter an HTTP or HTTPS URL (up to 2048 characters), without spaces, credentials or a fragment.";

export const MAX_DISPLAY_NAME_LENGTH = 100;

/** Matches the server rule: at most 100 characters and no control or invisible formatting characters. */
export function displayNameError(value: string): string | undefined {
  if (value.length > MAX_DISPLAY_NAME_LENGTH || /[\p{Cc}\p{Cf}]/u.test(value) || (value !== "" && isBlank(value)))
    return `Use up to ${MAX_DISPLAY_NAME_LENGTH} visible characters, without line breaks or hidden formatting.`;
  return undefined;
}

export function validateIdentityProviderStep(data: WizardData): FieldErrors {
  const errors = data.providerType === "oidc"
    ? validateOidcStep(data)
    : validateSamlStep(data);
  const nameError = displayNameError(data.displayName ?? "");
  return nameError ? { ...errors, displayName: nameError } : errors;
}

function validateSamlStep(data: WizardData): FieldErrors {
  const errors: FieldErrors = {};
  const hasMetadata = !isBlank(data.metadataXml);

  if (hasMetadata && !isLikelySamlMetadata(data.metadataXml)) {
    errors.metadataXml =
      new TextEncoder().encode(data.metadataXml).length > 128 * 1024 ? "SAML metadata must be at most 128 KiB." :
      "Enter well-formed SAML EntityDescriptor XML with an entity ID, an identity provider sign-in endpoint and a signing certificate. The server validates the certificate.";
  }

  if (!hasMetadata) {
    if (isBlank(data.entityId)) {
      errors.entityId =
        "Enter the identity provider entity ID, or upload SAML metadata above.";
    }
    if (isBlank(data.ssoUrl)) {
      errors.ssoUrl =
        "Enter the single sign-on URL, or upload SAML metadata above.";
    } else if (!isValidHttpUrl(data.ssoUrl)) {
      errors.ssoUrl = INVALID_URL;
    }
  } else if (!isBlank(data.ssoUrl) && !isValidHttpUrl(data.ssoUrl)) {
    errors.ssoUrl = INVALID_URL;
  }

  if (!hasMetadata && isBlank(data.signingCertificate)) {
    errors.signingCertificate =
      "Provide the identity provider signing certificate, or upload SAML metadata above.";
  } else if (
    !isBlank(data.signingCertificate) &&
    !isLikelyCertificate(data.signingCertificate)
  ) {
    errors.signingCertificate =
      "Provide a PEM certificate (-----BEGIN CERTIFICATE-----) or its base64 body.";
  }

  return errors;
}

function validateOidcStep(data: WizardData): FieldErrors {
  const errors: FieldErrors = {};
  const hasMetadata = !isBlank(data.metadataXml);

  if (hasMetadata && !isLikelyOidcDiscovery(data.metadataXml)) {
    errors.metadataXml =
      new TextEncoder().encode(data.metadataXml).length > 64 * 1024 ? "OIDC discovery JSON must be at most 64 KiB." :
      "Enter valid discovery JSON with issuer, authorization_endpoint, token_endpoint and jwks_uri HTTP or HTTPS URLs. userinfo_endpoint is optional and must be a valid URL when supplied.";
  }

  if (!hasMetadata) {
    if (isBlank(data.issuer)) {
      errors.issuer = "Enter the issuer, or paste the discovery document above.";
    } else if (!isValidHttpUrl(data.issuer)) {
      errors.issuer = INVALID_URL;
    }
    if (isBlank(data.authorizationUrl)) {
      errors.authorizationUrl =
        "Enter the authorization URL, or paste the discovery document above.";
    } else if (!isValidHttpUrl(data.authorizationUrl)) {
      errors.authorizationUrl = INVALID_URL;
    }
    if (isBlank(data.tokenUrl)) {
      errors.tokenUrl =
        "Enter the token URL, or paste the discovery document above.";
    } else if (!isValidHttpUrl(data.tokenUrl)) {
      errors.tokenUrl = INVALID_URL;
    }
    if (isBlank(data.jwksUrl)) {
      errors.jwksUrl =
        "Enter the JWKS URL, or paste the discovery document above.";
    } else if (!isValidHttpUrl(data.jwksUrl)) {
      errors.jwksUrl = INVALID_URL;
    }
  } else {
    if (
      !isBlank(data.authorizationUrl) &&
      !isValidHttpUrl(data.authorizationUrl)
    ) {
      errors.authorizationUrl = INVALID_URL;
    }
    if (!isBlank(data.tokenUrl) && !isValidHttpUrl(data.tokenUrl)) {
      errors.tokenUrl = INVALID_URL;
    }
  }

  if (!isBlank(data.userInfoUrl) && !isValidHttpUrl(data.userInfoUrl)) {
    errors.userInfoUrl = INVALID_URL;
  }
  if (isBlank(data.clientId)) {
    errors.clientId = "Enter the client ID issued by your provider.";
  }
  if (!["client_secret_post", "client_secret_basic", "client_secret_jwt"].includes(data.clientAuthMethod))
    errors.clientAuthMethod = "This authentication method is unavailable. Ask the issuer for a new invitation.";
  if (isBlank(data.clientSecret)) {
    errors.clientSecret = "Enter the client secret issued by your provider.";
  } else if (data.clientAuthMethod === "client_secret_jwt" && new TextEncoder().encode(data.clientSecret).length < 32) {
    errors.clientSecret = "JWT client secrets must be at least 32 bytes.";
  }

  return errors;
}

export function validateRotationStep(data: WizardData): FieldErrors {
  const errors: FieldErrors = {};
  if (data.providerType === "oidc") {
    if (isBlank(data.clientSecret)) {
      errors.clientSecret = "Enter the replacement client secret.";
    } else if (data.clientSecret.length > 8192) {
      errors.clientSecret = "The client secret is too long.";
    }
    return errors;
  }

  if (isBlank(data.signingCertificate)) {
    errors.signingCertificate = "Provide the replacement signing certificate.";
  } else if (data.signingCertificate.length > 64 * 1024) {
    errors.signingCertificate = "The signing certificate is too large.";
  } else if (!isLikelyCertificate(data.signingCertificate)) {
    errors.signingCertificate =
      "Provide a PEM certificate (-----BEGIN CERTIFICATE-----) or its base64 body.";
  }
  return errors;
}

export function validateMappingStep(data: WizardData, rules?: SetupContext["mappingRules"]): FieldErrors {
  const errors: FieldErrors = {};
  if (data.providerType === "saml") {
    if (data.principalType !== "SUBJECT" && isBlank(data.principalAttribute)) {
      errors.principalAttribute = "Enter the exact name or friendly name of the stable identity attribute.";
    } else if (data.principalAttribute.length > 256) {
      errors.principalAttribute = "The identity attribute name must be at most 256 characters.";
    }
    let metadataNameId: string | undefined;
    if (!data.nameIdPolicyFormat && data.metadataXml) {
      const document = new DOMParser().parseFromString(data.metadataXml, "application/xml");
      const root = document.documentElement;
      const namespace = "urn:oasis:names:tc:SAML:2.0:metadata";
      const descriptors = root.getElementsByTagNameNS(namespace, "IDPSSODescriptor");
      if (!document.querySelector("parsererror") && root.namespaceURI === namespace && root.localName === "EntityDescriptor" && descriptors.length === 1) {
        metadataNameId = descriptors[0].getElementsByTagNameNS(namespace, "NameIDFormat")[0]?.textContent?.trim();
      }
    }
    if (data.principalType === "SUBJECT" && (data.nameIdPolicyFormat || metadataNameId) === TRANSIENT_NAME_ID) {
      errors.nameIdPolicyFormat = "A transient NameID cannot identify a returning user. Choose a stable attribute or another NameID format.";
    }
  }
  data.mappers.forEach((mapper, index) => {
    const hasAttribute = !isBlank(mapper.attributeName);
    const hasUser = !isBlank(mapper.userAttribute);
    if (hasAttribute !== hasUser) {
      errors[`mapper-${index}`] =
        "Enter both the claim/attribute and the user field, or remove the row.";
    }
    if (hasAttribute && (mapper.attributeName.trim().length > 256 ||
      [...mapper.attributeName.trim()].some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) >= 127 && character.charCodeAt(0) <= 159 || '<>${}|\\'.includes(character)))) {
      errors[`mapper-${index}`] = "Enter one source name (up to 256 characters), without control characters or template expressions.";
    }
    const target = mapper.userAttribute.trim();
    if (hasUser && !(rules ? rules.some(rule => rule.target === target) : ["email", "firstName", "lastName", "username"].includes(target)))
      errors[`mapper-${index}`] = rules ? "Choose a user field allowed by this setup link." : "Use email, firstName, lastName or username as the Keycloak user field.";
    if (hasUser && data.mappers.some((other, i) => i !== index && other.userAttribute.trim() === target))
      errors[`mapper-${index}`] = "Keep only one mapping to each Keycloak user field.";
  });
  rules?.forEach(rule => {
    const selected = data.mappers.find(mapper => mapper.userAttribute.trim() === rule.target);
    const source = rule.defaultSourceByProtocol[data.providerType];
    if (rule.required && !selected) errors[`rule-${rule.id}`] = `Include the required ${rule.label} mapping.`;
    else if (selected && (!source || isBlank(selected.attributeName) || !rule.sourceEditable && selected.attributeName.trim() !== source.name))
      errors[`rule-${rule.id}`] = `Enter the ${rule.label} source allowed by this setup link.`;
  });
  return errors;
}

export function validateActivateStep(
  data: WizardData,
  context: SetupContext,
  probeSuccessful = false,
): FieldErrors {
  const errors: FieldErrors = {};
  const updatesExistingConnection = context.purpose === "ROTATE_CREDENTIALS" || context.purpose === "MAINTAIN";
  if (context.requireTwoSuccessfulTests && !probeSuccessful) {
    errors.requiredTests = "Complete two successful sign-ins as the same person with a stable identifier before activation.";
  } else if (updatesExistingConnection && !probeSuccessful) {
    // Updates replace trust for every user already linked to the connection; the server never accepts the risk.
    errors.requiredTests = "Complete a successful sign-in test through the updated connection before applying it.";
  } else if (!probeSuccessful && !data.acceptUntestedRisk) {
    errors.acceptUntestedRisk =
      "Confirm that you accept the risk of activating without a successful test.";
  }
  return errors;
}
