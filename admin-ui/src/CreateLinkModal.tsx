import { OwnerErrorSummary, OwnerFieldError } from "./OwnerFormErrors";
import { useOwnerValidation, type FieldErrors } from "./ownerValidation";
import {
  Alert,
  Button,
  Checkbox,
  Form,
  FormGroup,
  FormSelect,
  FormSelectOption,
  Modal,
  ModalVariant,
  TextInput,
} from "@patternfly/react-core";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { AdminApi, safeAdminError } from "./api";
import {
  ALL_PROVIDER_TYPES,
  type IdentityProviderTargetSummary,
  type OrganizationSummary,
  type SetupLink,
  type SetupLinkPurpose,
  type ProfileSummary,
  type ProfilePreview,
  type Protocol,
  type SetupPolicy,
  type TargetInspection,
  type MaintenanceCapability,
} from "./types";
import { providerTypeLabel } from "./format";
import { loadAllPages } from "./pagination";
import { OrganizationSetupHint } from "./OrganizationSetupHint";
import { ContextHelp } from "./ContextHelp";
import {
  OrganizationPicker,
  OrganizationSelect,
  MAX_LINK_ORGANIZATIONS,
} from "./OrganizationPicker";

const UNSCOPED = "__unscoped__";
export type ConnectionLinkMode = "new" | "update";
const MAX_EXPIRY_DAYS = 30;
const capabilityNames: Record<MaintenanceCapability, string> = {
  CREDENTIAL_ROTATION: "Rotate credential",
  ENDPOINTS: "Edit endpoints",
  DISPLAY_NAME: "Edit display name",
  PROFILE_MAPPINGS: "Edit user field mappings",
  CERTIFICATE_ADD: "Add signing certificate",
  CERTIFICATE_REPLACE: "Replace signing certificate",
  CERTIFICATE_RETIRE: "Retire signing certificate",
};

function applicableCapabilities(
  policy: SetupPolicy,
  target: TargetInspection,
): MaintenanceCapability[] {
  return policy.maintenanceCapabilities.filter(
    (capability) => !capabilityIssue(capability, policy, target),
  );
}

function capabilityIssue(
  capability: MaintenanceCapability,
  policy: SetupPolicy,
  target: TargetInspection,
): string | undefined {
  switch (capability) {
    case "DISPLAY_NAME":
    case "ENDPOINTS":
      return undefined;
    case "CREDENTIAL_ROTATION":
      return target.providerType === "oidc" && target.clientSecretRotationSupported
        ? undefined
        : "Client-secret rotation is unavailable for this authentication method.";
    case "PROFILE_MAPPINGS":
      return applicableMappings(policy, target.providerType).length
        ? undefined
        : "No editable user field mapping has a source for this connection protocol.";
    case "CERTIFICATE_ADD":
    case "CERTIFICATE_REPLACE":
    case "CERTIFICATE_RETIRE":
      if (target.providerType !== "saml" || !target.certificateChangesSupported)
        return "Signing certificate changes require SAML signature validation.";
      if (target.status === "INVALID_CERTIFICATE")
        return "The existing certificate set could not be inspected.";
      if (capability === "CERTIFICATE_ADD" && target.certificates.length >= 5)
        return "This connection already has five signing certificates.";
      if (
        capability === "CERTIFICATE_RETIRE" &&
        !target.certificates.some((cert) => cert.status === "CURRENT" || cert.status === "EXPIRING")
      )
        return "There is no currently valid certificate to retain.";
      return undefined;
  }
}

function applicableMappings(policy: SetupPolicy, providerType: string) {
  if (providerType !== "oidc" && providerType !== "saml") return [];
  return policy.mappings.filter((rule) => {
    if (rule.target.toLowerCase() === "username") return false;
    const source = rule.defaultSourceByProtocol[providerType as Protocol];
    return (
      !!source?.name.trim() &&
      (providerType === "oidc" ? source.kind === "OIDC_CLAIM" : source.kind !== "OIDC_CLAIM")
    );
  });
}

export function CreateLinkModal({
  mode = "new",
  connection,
  initialScope,
  api,
  organizations,
  organizationsEnabled = true,
  allowRealmWide = false,
  realmSelector,
  onCreated,
  onClose,
}: {
  mode?: ConnectionLinkMode;
  connection?: IdentityProviderTargetSummary;
  initialScope?: string;
  api: AdminApi;
  organizations: OrganizationSummary[];
  organizationsEnabled?: boolean;
  allowRealmWide?: boolean;
  realmSelector?: ReactNode;
  onCreated: (link: SetupLink) => void;
  onClose: () => void;
}) {
  const [purpose, setPurpose] = useState<SetupLinkPurpose>(
    connection || mode === "update" ? "ROTATE_CREDENTIALS" : "CREATE",
  );
  const [organizationId, setOrganizationId] = useState<string>(
    connection
      ? (initialScope ?? connection.organizationId ?? connection.organizationIds?.[0] ?? UNSCOPED)
      : (initialScope ?? (allowRealmWide ? UNSCOPED : (organizations[0]?.id ?? ""))),
  );
  const [providerTypes, setProviderTypes] = useState<string[]>([...ALL_PROVIDER_TYPES]);
  const [additionalOrganizationIds, setAdditionalOrganizationIds] = useState<string[]>([]);
  const [filterOrganization, setFilterOrganization] = useState<{
    api: AdminApi;
    organization: OrganizationSummary;
  }>();
  const [organizationNames, setOrganizationNames] = useState<{
    api: AdminApi;
    items: OrganizationSummary[];
  }>();
  const [targetOrganizationNames, setTargetOrganizationNames] = useState<{
    api: AdminApi;
    context: string;
    items: OrganizationSummary[];
  }>();
  const [expiryDays, setExpiryDays] = useState("7");
  const [requireTwoSuccessfulTests, setRequireTwoSuccessfulTests] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [profiles, setProfiles] = useState<ProfileSummary[]>([]);
  const [profileId, setProfileId] = useState("");
  const [preview, setPreview] = useState<ProfilePreview>();
  const [readyContext, setReadyContext] = useState("");
  const [ruleSummary, setRuleSummary] = useState<{
    api: AdminApi;
    context: string;
    value: ProfilePreview;
  }>();
  const [defaultPreview, setDefaultPreview] = useState<{
    api: AdminApi;
    organizationId: string;
    value: ProfilePreview;
  }>();
  const [previewError, setPreviewError] = useState<string>();
  const previewVersion = useRef(0);
  const previewContext = useRef<string>();

  // Load eligible targets only when an existing-connection update is selected.
  const [providers, setProviders] = useState<IdentityProviderTargetSummary[] | undefined>(
    connection ? [connection] : undefined,
  );
  const [targetId, setTargetId] = useState<string>(connection?.id ?? "");
  const [inspection, setInspection] = useState<TargetInspection>();
  const [inspectionTargetId, setInspectionTargetId] = useState("");
  const [inspectionError, setInspectionError] = useState<string>();

  const isRotation = purpose === "ROTATE_CREDENTIALS";
  const isMaintenance = purpose === "MAINTAIN";
  const targetsExisting = purpose !== "CREATE";
  const orgScoped = organizationId.length > 0 && organizationId !== UNSCOPED;
  const organizationIds = useMemo(
    () =>
      orgScoped && !targetsExisting
        ? [organizationId, ...additionalOrganizationIds.filter((id) => id !== organizationId)]
        : [],
    [orgScoped, targetsExisting, organizationId, additionalOrganizationIds],
  );
  const shared = organizationIds.length > 1;
  const organizationContext = JSON.stringify(organizationIds);
  const organizationRequest = useMemo(
    () =>
      shared ? { organizationIds } : { organizationId: orgScoped ? organizationId : undefined },
    [shared, organizationIds, orgScoped, organizationId],
  );
  const canPreviewDefault = typeof (api as Partial<AdminApi>).previewDefaultProfile === "function";

  useEffect(() => {
    if (!api.listProfiles || !organizationId) {
      setProfiles([]);
      setProfileId("");
      return;
    }
    let active = true;
    setProfiles([]);
    setProfileId("");
    loadAllPages(
      (first, max) => api.listProfiles(orgScoped ? organizationId : undefined, false, first, max),
      () => active,
    )
      .then((list) => {
        if (active) setProfiles(list.filter((item) => item.enabled));
      })
      .catch((reason) => {
        if (active) setPreviewError(safeAdminError(reason, "Could not load setup profiles."));
      });
    return () => {
      active = false;
    };
  }, [api, organizationId, orgScoped]);

  const selectedTarget = providers?.find((provider) => provider.id === targetId);
  const targetOrganizationIds = useMemo(
    () => selectedTarget?.organizationIds ??
      (selectedTarget?.organizationId ? [selectedTarget.organizationId] : []),
    [selectedTarget],
  );
  const targetOrganizationContext = JSON.stringify([targetId, targetOrganizationIds]);
  const rememberTargetOrganizations = useCallback((items: OrganizationSummary[]) => {
    setTargetOrganizationNames((previous) => {
      const available = [
        ...(previous?.api === api && previous.context === targetOrganizationContext ? previous.items : []),
        ...items,
      ];
      const names = new Map(available.filter((org) => targetOrganizationIds.includes(org.id)).map((org) => [org.id, org]));
      return { api, context: targetOrganizationContext, items: [...names.values()].slice(0, MAX_LINK_ORGANIZATIONS) };
    });
  }, [api, targetOrganizationContext, targetOrganizationIds]);
  const knownOrganizations = useMemo(
    () => [
      ...organizations,
      ...(organizationNames?.api === api ? organizationNames.items : []),
      ...(filterOrganization?.api === api ? [filterOrganization.organization] : []),
      ...(targetOrganizationNames?.api === api && targetOrganizationNames.context === targetOrganizationContext
        ? targetOrganizationNames.items : []),
    ],
    [api, organizations, organizationNames, filterOrganization, targetOrganizationNames, targetOrganizationContext],
  );
  const selectedProfile = profiles.find((item) => item.id === profileId);
  const ruleContext = JSON.stringify([
    profileId,
    selectedProfile?.revision,
    organizationId,
    organizationContext,
    purpose,
    isMaintenance ? targetId : "",
  ]);
  const issuanceContext = JSON.stringify([
    ruleContext,
    providerTypes,
    expiryDays,
    requireTwoSuccessfulTests,
  ]);
  // Keep the summary mounted during refreshes, but only a fresh preview may authorize issuance.
  const displayedPreview =
    !isRotation && ruleSummary?.api === api && ruleSummary.context === ruleContext
      ? ruleSummary.value
      : undefined;
  const unavailableCapabilities =
    isMaintenance && displayedPreview && inspection && inspectionTargetId === targetId
      ? displayedPreview.policy.maintenanceCapabilities.flatMap((capability) => {
          const reason = capabilityIssue(capability, displayedPreview.policy, inspection);
          return reason ? [`${capabilityNames[capability]}: ${reason}`] : [];
        })
      : [];
  const currentDefault =
    defaultPreview?.api === api && defaultPreview.organizationId === organizationContext
      ? defaultPreview.value
      : undefined;

  useEffect(() => {
    const version = ++previewVersion.current;
    setPreview(undefined);
    setPreviewError(undefined);
    if (
      (!profileId && (!canPreviewDefault || isMaintenance)) ||
      (profileId && !api.previewProfile) ||
      isRotation ||
      !organizationId ||
      (isMaintenance && !selectedTarget)
    )
      return;
    const selected = selectedProfile;
    if (profileId && !selected) return;
    const days = Number(expiryDays);
    if (
      !Number.isFinite(days) ||
      Math.round(days * 86400) < 1 ||
      days > MAX_EXPIRY_DAYS ||
      (!isMaintenance && !providerTypes.length)
    )
      return;
    const request = {
      purpose: isMaintenance ? ("MAINTAIN" as const) : ("CREATE" as const),
      ...organizationRequest,
      ...(selected ? { revision: selected.revision } : {}),
      protocols: (isMaintenance ? [selectedTarget!.providerType] : providerTypes) as Protocol[],
      ttlSeconds: Math.round(days * 86400),
      requireTwoSuccessfulTests: isMaintenance || requireTwoSuccessfulTests,
    };
    const context = ruleContext;
    const adaptOptions = previewContext.current !== context;
    const pending = profileId
      ? api.previewProfile(profileId, request)
      : api.previewDefaultProfile(request);
    pending
      .then((result) => {
        if (version === previewVersion.current) {
          previewContext.current = context;
          setPreview(result);
          setReadyContext(issuanceContext);
          setRuleSummary({ api, context, value: result });
          if (!profileId)
            setDefaultPreview({
              api,
              organizationId: organizationContext,
              value: result,
            });
        }
      })
      .catch(async () => {
        if (version !== previewVersion.current) return;
        try {
          const baseline = profileId
            ? await api.previewProfile(profileId, {
                purpose: isMaintenance ? "MAINTAIN" : "CREATE",
                ...organizationRequest,
                revision: selected?.revision,
              })
            : await api.previewDefaultProfile({
                purpose: "CREATE",
                ...organizationRequest,
              });
          if (version !== previewVersion.current) return;
          previewContext.current = context;
          if (adaptOptions) {
            if (!isMaintenance) setProviderTypes(baseline.policy.allowedProtocols);
            setExpiryDays(String(baseline.ttlSeconds / 86400));
            if (!isMaintenance)
              setRequireTwoSuccessfulTests(baseline.policy.requireTwoSuccessfulTests);
          } else {
            setPreviewError(
              "These options do not match the saved profile. Check the allowed protocols, lifetime and sign-in tests below.",
            );
          }
          setPreview(baseline);
          setReadyContext(issuanceContext);
          setRuleSummary({ api, context, value: baseline });
          if (!profileId)
            setDefaultPreview({
              api,
              organizationId: organizationContext,
              value: baseline,
            });
        } catch (reason) {
          if (version === previewVersion.current)
            setPreviewError(
              safeAdminError(reason, "This profile cannot issue a link with these options."),
            );
        }
      });
    const activePreview = previewVersion;
    return () => {
      activePreview.current++;
    };
  }, [
    api,
    profileId,
    selectedProfile,
    ruleContext,
    issuanceContext,
    organizationContext,
    organizationRequest,
    organizationId,
    orgScoped,
    isRotation,
    isMaintenance,
    selectedTarget,
    providerTypes,
    expiryDays,
    requireTwoSuccessfulTests,
    canPreviewDefault,
    purpose,
    targetId,
  ]);

  useEffect(() => {
    if (!targetsExisting) {
      return;
    }
    if (!organizationId) {
      setProviders([]);
      setTargetId("");
      return;
    }
    let cancelled = false;
    setProviders(undefined);
    setTargetId("");
    loadAllPages(
      (first, max) => api.listRotationTargets(orgScoped ? organizationId : undefined, first, max),
      () => !cancelled,
    )
      .then((list) => {
        if (cancelled) return;
        setProviders(list);
        setTargetId(list.some((item) => item.id === connection?.id) ? connection!.id : "");
      })
      .catch((reason: unknown) => {
        if (cancelled) return;
        setProviders([]);
        setError(safeAdminError(reason, "Could not load identity providers."));
      });
    return () => {
      cancelled = true;
    };
  }, [targetsExisting, organizationId, orgScoped, api, connection]);

  useEffect(() => {
    setInspection(undefined);
    setInspectionTargetId("");
    setInspectionError(undefined);
    if (!isMaintenance || !targetId) return;
    let active = true;
    api
      .inspectTarget(targetId, orgScoped ? organizationId : undefined)
      .then((result) => {
        if (active) {
          setInspection(result);
          setInspectionTargetId(targetId);
        }
      })
      .catch((reason) => {
        if (active)
          setInspectionError(safeAdminError(reason, "Could not inspect this connection."));
      });
    return () => {
      active = false;
    };
  }, [api, isMaintenance, targetId, organizationId, orgScoped]);

  const fields: FieldErrors = {};
  const expirySeconds = Math.round(Number(expiryDays) * 86400);
  if (
    !Number.isFinite(Number(expiryDays)) ||
    expirySeconds < 1 ||
    Number(expiryDays) > MAX_EXPIRY_DAYS
  )
    fields["expiry-days"] =
      "Expiry must be at least 1 second and at most 30 days. Fractional days such as 0.5 are allowed.";
  if (!organizationId || (!orgScoped && !allowRealmWide))
    fields.organization = "Select an available organization or realm association.";
  if (targetsExisting && !targetId) fields["target-idp"] = "Select the existing identity provider.";
  if (!targetsExisting && !providerTypes.length)
    fields["provider-types"] = "Select at least one provider type.";
  if (
    !isRotation &&
    (profileId || canPreviewDefault || isMaintenance) &&
    (!preview || readyContext !== issuanceContext || (profileId && preview.profileId !== profileId))
  )
    fields.profile = previewError || "Wait for the link rules to load before creating this link.";
  if (isMaintenance) {
    if (!profileId || !preview?.profileId || !preview.policy.maintenanceCapabilities.length)
      fields.profile = "Choose a saved profile that allows at least one connection update.";
    else if (
      !preview.policy.requireTwoSuccessfulTests ||
      !selectedTarget ||
      !preview.policy.allowedProtocols.includes(selectedTarget.providerType as Protocol)
    )
      fields.profile = "The profile must require two tests and allow this connection protocol.";
    if (targetId && (!inspection || inspectionTargetId !== targetId))
      fields["target-idp"] = inspectionError || "Wait for the current connection inspection.";
    else if (inspection && !inspection.enabled)
      fields["target-idp"] = "The existing connection is disabled.";
    else if (
      !fields.profile &&
      preview &&
      inspection &&
      !applicableCapabilities(preview.policy, inspection).length
    )
      fields.profile = "None of the updates allowed by this profile apply to this connection.";
  }
  if (organizationIds.length > MAX_LINK_ORGANIZATIONS)
    fields.organization = "Select at most 50 organizations (plugin limit).";
  if (!isRotation && preview?.policy.maxTtlSeconds && expirySeconds > preview.policy.maxTtlSeconds)
    fields["expiry-days"] =
      `This profile allows a maximum lifetime of ${preview.policy.maxTtlSeconds / 86400} days.`;
  if (!isRotation && previewError) fields.profile = previewError;
  if (
    !targetsExisting &&
    preview &&
    providerTypes.some(
      (protocol) => !preview.policy.allowedProtocols.includes(protocol as Protocol),
    )
  )
    fields["provider-types"] = "Select only the protocols allowed by the saved profile.";
  if (
    !isRotation &&
    preview?.policy.requireTwoSuccessfulTests &&
    !isMaintenance &&
    !requireTwoSuccessfulTests
  )
    fields["require-two-successful-tests"] = "This profile requires two successful sign-in tests.";
  if (
    !isRotation &&
    displayedPreview &&
    (displayedPreview.policy.domains.verificationRequired ||
      displayedPreview.policy.domains.routingPublicationAllowed)
  )
    fields.profile = "Edit and save this profile without retired DNS rules before creating a link.";
  const validation = useOwnerValidation(fields);

  const toggleType = (type: string, checked: boolean) => {
    setProviderTypes((current) =>
      checked ? [...new Set([...current, type])] : current.filter((t) => t !== type),
    );
  };

  const submit = async () => {
    setError(undefined);
    if (!validation.validate()) return;
    const days = Number(expiryDays);

    setBusy(true);
    try {
      const link = isMaintenance
        ? await api.createLink({
            purpose: "MAINTAIN",
            targetIdentityProviderId: targetId,
            profileId: preview!.profileId!,
            profileRevision: preview!.profileRevision,
            expirationSeconds: Math.round(days * 86400),
            requireTwoSuccessfulTests: true,
          })
        : isRotation
          ? await api.createLink({
              purpose: "ROTATE_CREDENTIALS",
              targetIdentityProviderId: targetId,
              expirationSeconds: Math.round(days * 86400),
              requireTwoSuccessfulTests,
            })
          : await api.createLink({
              ...(preview?.profileId
                ? {
                    profileId: preview.profileId,
                    profileRevision: preview.profileRevision,
                  }
                : {}),
              ...organizationRequest,
              allowedProviderTypes: providerTypes,
              expirationSeconds: Math.round(days * 86400),
              requireTwoSuccessfulTests,
            });
      onCreated(link);
    } catch (e) {
      setError(safeAdminError(e, "Could not create the setup link."));
    } finally {
      setBusy(false);
    }
  };

  const providerOptionLabel = (idp: IdentityProviderTargetSummary) =>
    `${idp.displayName || idp.alias} (${providerTypeLabel(idp.providerType)})`;

  return (
    <Modal
      className="sso-create-link-modal"
      variant={ModalVariant.small}
      title="Create setup link"
      isOpen
      onClose={() => {
        if (!busy) onClose();
      }}
      actions={[
        <Button key="create" variant="primary" onClick={submit} isLoading={busy} isDisabled={busy}>
          Create
        </Button>,
        <Button key="cancel" variant="link" onClick={onClose} isDisabled={busy}>
          Cancel
        </Button>,
      ]}
    >
      <Form>
        <fieldset disabled={busy} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
          {realmSelector}
          <OwnerErrorSummary validation={validation} />
          {error && <Alert variant="danger" isInline title={error} />}

          <section className="sso-link-section" aria-label="Connection">
            <fieldset disabled={busy} className="sso-link-purpose">
              <legend>Connection</legend>
              <label className="sso-field">
                <input
                  type="radio"
                  name="connection-purpose"
                  checked={!targetsExisting}
                  onChange={() => setPurpose("CREATE")}
                />{" "}
                Set up a new connection
              </label>
              <label className="sso-field">
                <input
                  type="radio"
                  name="connection-purpose"
                  checked={targetsExisting}
                  onChange={() => setPurpose("ROTATE_CREDENTIALS")}
                />{" "}
                Update an existing connection
              </label>
            </fieldset>

            {!organizationsEnabled && !allowRealmWide && <OrganizationSetupHint />}
            {targetsExisting ? (
              <FormGroup
                label="Find connections in"
                fieldId="organization"
                isRequired
                labelIcon={
                  <ContextHelp label="organization selection">
                    Filters the connection list. It does not change which organizations use the
                    connection.
                  </ContextHelp>
                }
              >
                <OrganizationSelect
                  api={organizationsEnabled ? api : undefined}
                  organizations={knownOrganizations}
                  selectProps={{
                    ...validation.props("organization"),
                    validated: validation.errors.organization ? "error" : "default",
                  }}
                  value={organizationId}
                  onChange={(value, organization) => {
                    setOrganizationId(value);
                    setFilterOrganization(organization ? { api, organization } : undefined);
                    if (!value || value === UNSCOPED) setAdditionalOrganizationIds([]);
                    else setAdditionalOrganizationIds((ids) => ids.filter((id) => id !== value));
                  }}
                  label="Find connections in"
                  onPageLoaded={rememberTargetOrganizations}
                  fixedOptions={
                    allowRealmWide ? [{ value: UNSCOPED, label: "Realm Connection (no orgs)" }] : []
                  }
                />
              </FormGroup>
            ) : (
              <FormGroup
                label="Organizations"
                fieldId="organization"
                isRequired
                labelIcon={
                  <ContextHelp label="organization selection">
                    Choose one or more organizations for one connection. A shared connection uses
                    native Keycloak associations and requires permission for every selected
                    organization.
                  </ContextHelp>
                }
              >
                <div
                  {...validation.props("organization")}
                  role="group"
                  aria-label="Organizations"
                  tabIndex={-1}
                >
                  {organizationsEnabled && (
                    <OrganizationPicker
                      api={api}
                      organizations={knownOrganizations}
                      selectedIds={organizationIds}
                      onChange={(ids, items) => {
                        setOrganizationNames({ api, items });
                        setOrganizationId(ids[0] ?? "");
                        setAdditionalOrganizationIds(ids.slice(1));
                      }}
                    />
                  )}
                  {allowRealmWide && (
                    <Checkbox
                      id="realm-connection"
                      label="Realm Connection (no orgs)"
                      className="sso-top"
                      isChecked={organizationId === UNSCOPED}
                      onChange={(_event, checked) => {
                        setOrganizationId(checked ? UNSCOPED : "");
                        setAdditionalOrganizationIds([]);
                        setOrganizationNames(undefined);
                      }}
                    />
                  )}
                </div>
              </FormGroup>
            )}

            <OwnerFieldError id="organization" errors={validation.errors} />
            {shared && (
              <p>
                One shared connection for {organizationIds.length} organizations.
                <ContextHelp label="shared connection rules">
                  This plugin supports up to 50 organizations per connection. A shared connection
                  requires realm-level rules. Updates affect every linked organization and require
                  permission for all of them. Existing membership settings stay unchanged.
                </ContextHelp>
              </p>
            )}
            {targetsExisting && selectedTarget && (
              <section aria-label="Connection organizations">
                <h3>Connection organizations</h3>
                <p>
                  {targetOrganizationIds.length
                    ? targetOrganizationIds
                        .map((id) => knownOrganizations.find((org) => org.id === id)?.name ?? id)
                        .join(", ")
                    : "Realm Connection (no orgs)"}
                </p>
                {targetOrganizationIds.length > 1 && (
                  <p>
                    This update affects all {targetOrganizationIds.length} linked organizations.
                  </p>
                )}
              </section>
            )}
          </section>
          <section className="sso-link-section" aria-labelledby="link-requirements-heading">
            <h3 id="link-requirements-heading">Link requirements</h3>
            <FormGroup fieldId="require-two-successful-tests">
              <div className="sso-test-requirement">
                <Checkbox
                  {...validation.props("require-two-successful-tests")}
                  label="Require two successful sign-in tests"
                  isValid={!validation.errors["require-two-successful-tests"]}
                  isChecked={isMaintenance || requireTwoSuccessfulTests}
                  isDisabled={isMaintenance}
                  onChange={(_event, checked) => setRequireTwoSuccessfulTests(checked)}
                />
                <ContextHelp label="two successful sign-in tests">
                  Two fresh sign-ins must return the same stable account ID. A different account
                  fails the check. Required tests cannot be skipped; broader connection updates
                  always require them.
                </ContextHelp>
              </div>
              <OwnerFieldError id="require-two-successful-tests" errors={validation.errors} />
            </FormGroup>
            <FormGroup
              label="Expires after (days)"
              fieldId="expiry-days"
              labelIcon={
                <ContextHelp label="link expiry">
                  The link stops working after this time. Use days; 0.5 means 12 hours. The maximum
                  is 30 days or the selected profile's lower limit.
                </ContextHelp>
              }
            >
              <TextInput
                {...validation.props("expiry-days")}
                step="any"
                type="number"
                min={1 / 86400}
                max={MAX_EXPIRY_DAYS}
                value={expiryDays}
                onChange={(_e, value) => setExpiryDays(value)}
              />
              <OwnerFieldError id="expiry-days" errors={validation.errors} />
            </FormGroup>
          </section>
          <section className="sso-link-section" aria-labelledby="connection-options-heading">
            <h3 id="connection-options-heading">Connection options</h3>
            {targetsExisting ? (
              <FormGroup label="Existing connection" fieldId="target-idp">
                <FormSelect
                  {...validation.props("target-idp")}
                  validated={validation.errors["target-idp"] ? "error" : "default"}
                  value={targetId}
                  onChange={(_e, value) => setTargetId(value)}
                  aria-label="Existing connection"
                  aria-busy={providers === undefined}
                  isDisabled={!providers?.length}
                >
                  <FormSelectOption
                    value=""
                    label={
                      providers === undefined
                        ? "Loading connections…"
                        : providers.length === 0
                          ? "No SAML or OIDC connections are available for this selection."
                          : "Select an existing connection"
                    }
                  />
                  {providers?.map((idp) => (
                    <FormSelectOption
                      key={idp.id}
                      value={idp.id}
                      label={providerOptionLabel(idp)}
                    />
                  ))}
                </FormSelect>
                {selectedTarget && <div className="sso-labeled-context">
                  {selectedTarget.displayName && <span><span className="sso-context-label">Display name: </span>{selectedTarget.displayName}</span>}
                  <span><span className="sso-context-label">Alias: </span>{selectedTarget.alias}</span>
                  <span><span className="sso-context-label">Connection ID: </span><code>{selectedTarget.id}</code></span>
                </div>}
              </FormGroup>
            ) : (
              <>
                <FormGroup label="Allowed provider types" fieldId="provider-types">
                  <span id="provider-types" tabIndex={-1} />
                  <OwnerFieldError id="provider-types" errors={validation.errors} />
                  {ALL_PROVIDER_TYPES.map((type) => (
                    <Checkbox
                      key={type}
                      id={`type-${type}`}
                      aria-invalid={!!validation.errors["provider-types"]}
                      aria-describedby={
                        validation.errors["provider-types"] ? "provider-types-error" : undefined
                      }
                      label={providerTypeLabel(type)}
                      isChecked={providerTypes.includes(type)}
                      onChange={(_e, checked) => toggleType(type, checked)}
                    />
                  ))}
                </FormGroup>
              </>
            )}

            <OwnerFieldError id="target-idp" errors={validation.errors} />
            {targetsExisting && (
              <FormGroup
                label="Allowed updates"
                fieldId="allowed-updates"
                isRequired
                labelIcon={
                  <ContextHelp label="allowed updates">
                    Credential only replaces the OIDC application password or SAML signing
                    certificate. Broader updates require a saved profile and two successful tests.
                  </ContextHelp>
                }
              >
                <FormSelect
                  id="allowed-updates"
                  aria-label="Allowed updates"
                  value={purpose}
                  onChange={(_event, value) =>
                    setPurpose(value as "ROTATE_CREDENTIALS" | "MAINTAIN")
                  }
                >
                  <FormSelectOption value="ROTATE_CREDENTIALS" label="Credential only" />
                  <FormSelectOption value="MAINTAIN" label="Changes allowed by a setup profile" />
                </FormSelect>
              </FormGroup>
            )}

            {!isRotation &&
              organizationId &&
              (profiles.length > 0 || isMaintenance || canPreviewDefault) && (
                <FormGroup
                  label="Setup profile"
                  fieldId="profile"
                  isRequired={isMaintenance}
                  labelIcon={
                    <ContextHelp label="setup profile and default rules">
                      Profiles supply invitation rules. For new connections, the realm default
                      takes priority over the instance default. Shared defaults follow the latest
                      revision; a realm default needs its new revision selected after an edit.
                      Existing invitations keep their saved rules.
                    </ContextHelp>
                  }
                >
                  <FormSelect
                    {...validation.props("profile")}
                    validated={validation.errors.profile ? "error" : "default"}
                    aria-label="Setup profile"
                    value={profileId}
                    onChange={(_e, value) => setProfileId(value)}
                  >
                    <FormSelectOption
                      value=""
                      label={
                        isMaintenance
                          ? "Select a profile for these updates"
                          : currentDefault?.profileId
                            ? `Use default: ${profiles.find((item) => item.id === currentDefault.profileId)?.name ?? currentDefault.policy.branding.name}`
                            : currentDefault
                              ? "Standard rules (no profile)"
                              : profileId
                                ? "Use the default profile"
                                : previewError
                                  ? "Default profile unavailable"
                                  : "Loading default profile…"
                      }
                    />
                    {profiles.map((profile) => (
                      <FormSelectOption
                        key={profile.id}
                        value={profile.id}
                          label={`${profile.name}${profile.scope === "INSTANCE" ? " · Instance profile" : ""} · revision ${profile.revision}`}
                      />
                    ))}
                  </FormSelect>
                </FormGroup>
              )}
            {!(
              organizationId &&
              !isRotation &&
              (profiles.length > 0 || isMaintenance || canPreviewDefault)
            ) && <span id="profile" tabIndex={-1} />}
            <OwnerFieldError id="profile" errors={validation.errors} />
            {previewError && <Alert variant="warning" isInline title={previewError} role="alert" />}
            {!isRotation &&
              organizationId &&
              (profileId || (!isMaintenance && canPreviewDefault)) &&
              !displayedPreview &&
              !previewError && (
                <p role="status" aria-live="polite">
                  Loading link rules…
                </p>
              )}
            {displayedPreview && (
              <Alert
                aria-busy={!preview}
                variant="info"
                isInline
                title={`${displayedPreview.policy.branding.name} · ${displayedPreview.profileId ? `revision ${displayedPreview.profileRevision}` : "standard rules"}`}
              >
                <p>
                  Protocols: {displayedPreview.policy.allowedProtocols.join(", ").toUpperCase()}
                  .
                </p>
                {isMaintenance && (
                  <p>
                    Allowed updates:{" "}
                    {displayedPreview.policy.maintenanceCapabilities.length
                      ? displayedPreview.policy.maintenanceCapabilities
                          .map((capability) => capabilityNames[capability])
                          .join(", ")
                      : "none"}
                    . The recipient can change only these fields.
                  </p>
                )}
                {isMaintenance &&
                  displayedPreview.policy.maintenanceCapabilities.includes("PROFILE_MAPPINGS") && (
                    <p>
                      Editable mapping selections:{" "}
                      {applicableMappings(
                        displayedPreview.policy,
                        selectedTarget?.providerType ?? "",
                      )
                        .map((rule) => rule.label)
                        .join(", ") || "none"}
                      . Username mapping is fixed.
                    </p>
                  )}
                {isMaintenance && inspection && inspectionTargetId === targetId && (
                  <p>
                    Applicable to this connection:{" "}
                    {applicableCapabilities(displayedPreview.policy, inspection)
                      .map((capability) => capabilityNames[capability])
                      .join(", ") || "none"}
                    .
                  </p>
                )}
                {isMaintenance && unavailableCapabilities.length > 0 && (
                  <p>Unavailable updates: {unavailableCapabilities.join(" ")}</p>
                )}
              </Alert>
            )}
            {isMaintenance &&
              targetId &&
              (!inspection || inspectionTargetId !== targetId) &&
              !inspectionError && (
                <p role="status" aria-live="polite">
                  Inspecting current connection…
                </p>
              )}
            {isMaintenance && inspectionError && (
              <Alert variant="warning" isInline title={inspectionError} />
            )}
            {isMaintenance && inspection && inspectionTargetId === targetId && (
              <section aria-label="Current connection inspection">
                <h3>Current connection health: {inspection.status}</h3>
                <p>
                  {inspection.displayName || selectedTarget?.alias} ·{" "}
                  {providerTypeLabel(inspection.providerType)} ·{" "}
                  {inspection.enabled ? "enabled" : "disabled"}
                </p>
                <p>
                  Credentials present:{" "}
                  {Object.entries(inspection.credentialPresent)
                    .filter(([, present]) => present)
                    .map(([name]) => name)
                    .join(", ") || "none"}
                  . Secret values are never shown.
                </p>
                <p>
                  {inspection.providerType === "oidc"
                    ? inspection.clientSecretRotationSupported
                      ? "Client-secret rotation supported."
                      : "Client-secret rotation unavailable for this authentication method."
                    : inspection.certificateChangesSupported
                      ? "Signing certificate changes supported."
                      : "Signing certificate changes unavailable because signature validation is off."}
                </p>
                <h4>Current endpoints</h4>
                {Object.entries(inspection.endpoints).length ? (
                  <ul>
                    {Object.entries(inspection.endpoints).map(([name, url]) => (
                      <li key={name}>
                        {name}: {url}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p>None reported.</p>
                )}
                <h4>Signing certificates</h4>
                {inspection.certificates.length ? (
                  <ul>
                    {inspection.certificates.map((cert) => (
                      <li key={cert.fingerprint}>
                        {cert.status} · fingerprint {cert.fingerprint} · valid{" "}
                        {new Date(cert.notBefore * 1000).toLocaleDateString()}–
                        {new Date(cert.notAfter * 1000).toLocaleDateString()}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p>None reported.</p>
                )}
                <p>
                  These details show the current connection. If it changes before the link is used,
                  a new link may be needed.
                </p>
              </section>
            )}
          </section>
        </fieldset>
      </Form>
    </Modal>
  );
}
