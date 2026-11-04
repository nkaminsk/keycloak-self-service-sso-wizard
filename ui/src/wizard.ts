import type { DraftMapper, DraftRequest, MappingRule } from "./api";

/**
 * All user-entered wizard form state. The external user never supplies an alias or organization id - those
 * are owned by the backend via the setup link.
 */
export type ProviderType = "saml" | "oidc";
export type SamlPrincipalType = "SUBJECT" | "ATTRIBUTE" | "FRIENDLY_ATTRIBUTE";
export const TRANSIENT_NAME_ID = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
export const PERSISTENT_NAME_ID = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

/**
 * Default attribute mappings, pre-filled so a non-expert has something sensible to bind to instead of a blank
 * form. SAML attribute names vary by provider and are NOT auto-mapped by Keycloak, so we seed the common ones;
 * OIDC standard claims (email, given_name, family_name) are mapped automatically, so no rows are needed.
 */
export function defaultMappersFor(type: ProviderType): DraftMapper[] {
  if (type === "saml") {
    return [
      { name: "email", attributeName: "email", userAttribute: "email" },
      {
        name: "first name",
        attributeName: "firstName",
        userAttribute: "firstName",
      },
      {
        name: "last name",
        attributeName: "lastName",
        userAttribute: "lastName",
      },
    ];
  }
  return [];
}

export function policyMappersFor(type: ProviderType, rules?: MappingRule[], defaultTargets?: string[]): DraftMapper[] {
  if (!rules) return defaultMappersFor(type);
  return rules.filter(rule => defaultTargets === undefined || rule.required || defaultTargets.includes(rule.target))
    .map(rule => ({ name: rule.label, userAttribute: rule.target,
    attributeName: rule.defaultSourceByProtocol[type]?.name ?? "",
    sourceKind: rule.defaultSourceByProtocol[type]?.kind })).filter(mapper => mapper.attributeName);
}

export type WizardData = {
  providerType: ProviderType;
  displayName: string;
  /** SAML metadata XML or OIDC discovery document, depending on providerType. */
  metadataXml: string;
  // SAML
  entityId: string;
  ssoUrl: string;
  sloUrl: string;
  signingCertificate: string;
  principalType: SamlPrincipalType;
  principalAttribute: string;
  nameIdPolicyFormat: string;
  signAuthnRequests: boolean;
  requestSigningRequired: boolean;
  requestBinding?: "HTTP_REDIRECT" | "HTTP_POST";
  // OIDC
  authorizationUrl: string;
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  clientAuthMethod: import("./api").OidcAuthMethod;
  jwtAudience: "TOKEN_ENDPOINT" | "ISSUER";
  userInfoUrl: string;
  jwksUrl: string;
  issuer: string;
  mappers: DraftMapper[];
  hideOnLogin: boolean;
  acceptUntestedRisk: boolean;
};

export const emptyWizardData: WizardData = {
  providerType: "saml",
  displayName: "",
  metadataXml: "",
  entityId: "",
  ssoUrl: "",
  sloUrl: "",
  signingCertificate: "",
  principalType: "SUBJECT",
  principalAttribute: "",
  nameIdPolicyFormat: "",
  signAuthnRequests: false,
  requestSigningRequired: false,
  authorizationUrl: "",
  tokenUrl: "",
  clientId: "",
  clientSecret: "",
  clientAuthMethod: "client_secret_post",
  jwtAudience: "TOKEN_ENDPOINT",
  userInfoUrl: "",
  jwksUrl: "",
  issuer: "",
  mappers: defaultMappersFor("saml"),
  hideOnLogin: false,
  acceptUntestedRisk: false,
};

type RotationInput = Pick<WizardData, "clientSecret" | "signingCertificate"> &
  Partial<WizardData>;

/** Constructs a credential-only payload. Extra form fields cannot cross this boundary. */
export function buildRotationPayload(
  providerType: ProviderType,
  input: RotationInput,
): DraftRequest {
  return providerType === "oidc"
    ? {
        providerType,
        rotation: { clientSecret: input.clientSecret.trim() },
      }
    : {
        providerType,
        rotation: {
          signingCertificates: [input.signingCertificate.trim()],
        },
      };
}

const optional = (value: string): string | undefined =>
  value.trim() || undefined;

/** Preview only; the server independently enforces the metadata requirement. */
export function samlMetadataRequiresRequestSigning(xml: string): boolean {
  if (!xml || xml.length > 128 * 1024 || /<!DOCTYPE/i.test(xml)) return false;
  const document = new DOMParser().parseFromString(xml, "application/xml");
  const root = document.documentElement;
  const namespace = "urn:oasis:names:tc:SAML:2.0:metadata";
  if (document.querySelector("parsererror") || root.localName !== "EntityDescriptor" || root.namespaceURI !== namespace) return false;
  const descriptors = root.getElementsByTagNameNS(namespace, "IDPSSODescriptor");
  return descriptors.length === 1 && ["true", "1"].includes(descriptors[0].getAttribute("WantAuthnRequestsSigned")?.trim() ?? "");
}

/** Constructs a typed create request with no escape hatch for arbitrary Keycloak config. */
export function buildCreatePayload(
  data: WizardData,
): DraftRequest {
  const common = {
    providerType: data.providerType,
    displayName: optional(data.displayName),
    mappers: data.mappers
      .filter(
        (mapper) =>
          mapper.attributeName.trim() && mapper.userAttribute.trim(),
      )
      .map((mapper) => ({
        name: optional(mapper.name ?? ""),
        attributeName: mapper.attributeName.trim(),
        userAttribute: mapper.userAttribute.trim(),
      })),
  } satisfies Omit<DraftRequest, "saml" | "oidc" | "rotation">;

  if (data.providerType === "oidc") {
    const discoveryJson = optional(data.metadataXml);
    return {
      ...common,
      providerType: "oidc",
      oidc: discoveryJson
        ? {
            discoveryJson,
            clientId: data.clientId.trim(),
            clientSecret: data.clientSecret.trim(),
            clientAuthMethod: data.clientAuthMethod,
            ...(data.clientAuthMethod === "client_secret_jwt" ? { jwtAudience: data.jwtAudience } : {}),
          }
        : {
            issuer: optional(data.issuer),
            authorizationUrl: optional(data.authorizationUrl),
            tokenUrl: optional(data.tokenUrl),
            userInfoUrl: optional(data.userInfoUrl),
            jwksUrl: optional(data.jwksUrl),
            clientId: data.clientId.trim(),
            clientSecret: data.clientSecret.trim(),
            clientAuthMethod: data.clientAuthMethod,
            ...(data.clientAuthMethod === "client_secret_jwt" ? { jwtAudience: data.jwtAudience } : {}),
          },
    };
  }

  const metadataXml = optional(data.metadataXml);
  return {
    ...common,
    providerType: "saml",
    saml: {
      ...(data.requestBinding ? { requestBinding: data.requestBinding } : {}),
      ...(metadataXml ? { metadataXml } : {
          entityId: optional(data.entityId),
          singleSignOnServiceUrl: optional(data.ssoUrl),
          singleLogoutServiceUrl: optional(data.sloUrl),
          signingCertificates: [data.signingCertificate.trim()],
        }),
      nameIdPolicyFormat: optional(data.nameIdPolicyFormat) ?? (metadataXml ? undefined : PERSISTENT_NAME_ID),
      principalType: data.principalType,
      principalAttribute: data.principalType === "SUBJECT" ? undefined : optional(data.principalAttribute),
      signAuthnRequests: data.signAuthnRequests || data.requestSigningRequired || samlMetadataRequiresRequestSigning(data.metadataXml),
    },
  };
}
