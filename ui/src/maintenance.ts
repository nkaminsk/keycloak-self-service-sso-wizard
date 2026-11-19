import type { DraftMapper, DraftRequest, MaintenanceEndpoint, MaintenanceRequest, SetupContext, TargetInspection } from "./api";
import { displayNameError, isLikelyCertificate, isValidHttpUrl } from "./validation";
import { validMappingSource } from "../../shared-ui/mappingSources";

export const endpointLabels: Record<MaintenanceEndpoint, string> = {
  authorizationUrl: "Authorization URL", tokenUrl: "Token URL", userInfoUrl: "User info URL",
  jwksUrl: "JWKS URL", logoutUrl: "Logout URL", singleSignOnServiceUrl: "Single sign-on URL",
  singleLogoutServiceUrl: "Single logout URL",
};
export const endpointsFor = (target: TargetInspection): MaintenanceEndpoint[] => target.providerType === "oidc"
  ? ["authorizationUrl", "tokenUrl", "userInfoUrl", "jwksUrl", "logoutUrl"]
  : target.backchannelLogoutOwnerManaged ? ["singleSignOnServiceUrl"] : ["singleSignOnServiceUrl", "singleLogoutServiceUrl"];

export type MaintenanceData = {
  displayNameSelected: boolean; displayName: string;
  endpoints: Partial<Record<MaintenanceEndpoint, string>>; selectedEndpoints: MaintenanceEndpoint[];
  keepEndpoints: MaintenanceEndpoint[];
  mappers: DraftMapper[]; selectedMapperTargets: string[];
  clientSecretSelected: boolean; clientSecret: string;
  certificateOperation: "" | "ADD" | "REPLACE" | "RETIRE";
  certificates: string;
};

export type CertificateOperation = Exclude<MaintenanceData["certificateOperation"], "">;

/** Passive target inspection and frozen policy both have to permit the exact certificate operation. */
export function certificateOperationAvailable(operation: CertificateOperation, target: TargetInspection,
  context: SetupContext): boolean {
  if (target.providerType !== "saml" || !target.enabled || target.drift || !target.certificateChangesSupported ||
      target.status === "INVALID_CERTIFICATE" || !context.maintenanceCapabilities?.includes(`CERTIFICATE_${operation}`)) return false;
  if (operation === "ADD") return target.certificates.length < 5;
  if (operation === "RETIRE") return target.certificates.some(cert => cert.status === "CURRENT" || cert.status === "EXPIRING");
  return true;
}

export function emptyMaintenance(target: TargetInspection): MaintenanceData {
  return { displayNameSelected: false, displayName: target.displayName, endpoints: {},
    selectedEndpoints: [], keepEndpoints: [], mappers: target.mappers.map(mapper => ({ ...mapper })), selectedMapperTargets: [],
    clientSecretSelected: false, clientSecret: "", certificateOperation: "", certificates: "" };
}

export function selectedMaintenance(target: TargetInspection, prior: MaintenanceRequest, clientSecretSelected = false): MaintenanceData {
  return { ...emptyMaintenance(target), displayNameSelected: prior.displayName !== undefined,
    displayName: prior.displayName ?? target.displayName,
    endpoints: { ...prior.endpoints }, keepEndpoints: prior.keepEndpoints ?? [],
    selectedEndpoints: endpointsFor(target).filter(key => prior.endpoints?.[key] != null || prior.keepEndpoints?.includes(key)),
    mappers: prior.mappers?.length ? [...target.mappers.filter(mapper => !prior.mappers?.some(selected => selected.userAttribute === mapper.userAttribute)), ...prior.mappers] : target.mappers,
    selectedMapperTargets: prior.mappers?.map(mapper => mapper.userAttribute) ?? [],
    clientSecretSelected, clientSecret: "", certificateOperation: prior.certificateOperation ?? "",
    certificates: prior.signingCertificates?.join("\n") ?? "" };
}

export function certificatesFromText(value: string): string[] {
  const trimmed = value.trim();
  if (!trimmed) return [];
  if (trimmed.includes("-----BEGIN CERTIFICATE-----") || trimmed.includes("-----END CERTIFICATE-----")) {
    const block = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
    const certificates = trimmed.match(block) ?? [];
    if (!certificates.length || trimmed.replace(block, "").replace(/[\s,]/g, ""))
      throw new Error("Mixed or unparsed certificate text");
    return certificates;
  }
  return trimmed.split(/[\s,]+/).filter(Boolean);
}

export function validateMaintenance(data: MaintenanceData, target: TargetInspection, context: SetupContext,
  correcting: boolean, replaceCredential: boolean): Record<string, string> {
  const errors: Record<string, string> = {};
  const allowed = new Set(context.maintenanceCapabilities ?? []);
  if (data.displayNameSelected && (!allowed.has("DISPLAY_NAME") || !data.displayName.trim() || displayNameError(data.displayName)))
    errors.displayName = "Enter an allowed display name (up to 100 visible characters).";
  if (data.selectedEndpoints.length && !allowed.has("ENDPOINTS")) errors.endpoints = "Endpoint changes are unavailable.";
  for (const key of data.selectedEndpoints) {
    if (correcting && data.keepEndpoints.includes(key) && !data.endpoints[key]) continue;
    try {
      const endpoint = data.endpoints[key] ?? "";
      if (!isValidHttpUrl(endpoint)) throw Error();
      const url = new URL(endpoint);
      if (target.providerType === "oidc") {
        let original: URL | undefined;
        try { original = new URL(target.endpoints[key] ?? ""); } catch { /* The owner must establish the endpoint first. */ }
        if (!original || !["http:", "https:"].includes(original.protocol) || original.username || original.password || original.hash || original.origin !== url.origin)
          errors[key] = "Keep the current scheme, host and port. Ask a realm owner to configure a different server in Keycloak.";
      }
    }
    catch { errors[key] = `Enter a valid HTTP or HTTPS ${endpointLabels[key].toLowerCase()}.`; }
  }
  if (data.selectedMapperTargets.length && !allowed.has("PROFILE_MAPPINGS")) errors.mappers = "Mapping changes are unavailable.";
  for (const targetName of data.selectedMapperTargets) {
    const mapper = data.mappers.find(item => item.userAttribute === targetName);
    const rule = context.mappingRules?.find(item => item.target === targetName);
    if (!mapper || !rule || targetName.toLowerCase() === "username" || !validMappingSource(target.providerType, mapper.attributeName) ||
      (!rule.sourceEditable && mapper.attributeName !== rule.defaultSourceByProtocol[target.providerType]?.name))
      errors[`mapper-${targetName}`] = "Choose an allowed non-username profile source.";
  }
  if (data.clientSecretSelected) {
    if (target.providerType !== "oidc" || !allowed.has("CREDENTIAL_ROTATION") || !target.clientSecretRotationSupported)
      errors.clientSecret = "Credential rotation is unavailable for this connection.";
    else if ((!correcting || replaceCredential) && (!data.clientSecret.trim() || data.clientSecret.length > 8192))
      errors.clientSecret = "Enter a replacement client secret.";
  }
  if (data.certificateOperation) {
    if (!certificateOperationAvailable(data.certificateOperation, target, context))
      errors.certificates = "Certificate changes are unavailable for this connection.";
    else if (!correcting || replaceCredential) {
      let certificates: string[] = [];
      try { certificates = certificatesFromText(data.certificates); }
      catch { errors.certificates = "Use complete PEM blocks or base64 entries; mixed or unparsed text is not accepted."; }
      if (!errors.certificates && (!certificates.length || certificates.length > 5 || certificates.some(cert => !isLikelyCertificate(cert))))
        errors.certificates = "Provide one to five PEM or base64 certificates.";
    }
  }
  if (!data.displayNameSelected && !data.selectedEndpoints.length && !data.selectedMapperTargets.length &&
    !data.clientSecretSelected && !data.certificateOperation) errors.maintenance = "Select at least one permitted change.";
  return errors;
}

export function buildMaintenancePayload(type: "oidc" | "saml", data: MaintenanceData,
  correcting = false, replaceCredential = false): DraftRequest {
  const maintenance: MaintenanceRequest = {};
  if (data.displayNameSelected) maintenance.displayName = data.displayName.trim();
  const keep = data.selectedEndpoints.filter(key => correcting && data.keepEndpoints.includes(key) && !data.endpoints[key]);
  const replace = data.selectedEndpoints.filter(key => !keep.includes(key));
  if (keep.length) maintenance.keepEndpoints = keep;
  if (replace.length) maintenance.endpoints = Object.fromEntries(replace.map(key => [key, data.endpoints[key]?.trim()])) as MaintenanceRequest["endpoints"];
  if (data.selectedMapperTargets.length) maintenance.mappers = data.mappers.filter(mapper => data.selectedMapperTargets.includes(mapper.userAttribute));
  if (!correcting || replaceCredential) {
    if (data.clientSecretSelected) maintenance.clientSecret = data.clientSecret;
    if (data.certificateOperation) {
      maintenance.certificateOperation = data.certificateOperation;
      maintenance.signingCertificates = certificatesFromText(data.certificates);
    }
  }
  return { providerType: type, maintenance };
}
