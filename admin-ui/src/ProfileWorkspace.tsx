import { OwnerErrorSummary, OwnerFieldError } from "./OwnerFormErrors";
import { plainText, useOwnerValidation } from "./ownerValidation";
import { ContextHelp } from "./ContextHelp";
import { Alert, Button, Modal, ModalVariant, Spinner, Title } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { useCallback, useEffect, useRef, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import { blankPolicy, newCustomMapping, policyFieldErrors } from "./profilePolicy";
import { loadAllPages } from "./pagination";
import {
  MAINTENANCE_CAPABILITIES,
  type MaintenanceCapability,
  type MappingRule,
  type ProfileSettings,
  type ProfileSummary,
  type ProfileView,
  type Protocol,
  type SetupPolicy,
} from "./types";

const methods = [
  "client_secret_post",
  "client_secret_basic",
  "client_secret_jwt",
] as const;
const methodLabels = {
  client_secret_post: "Client secret in request body",
  client_secret_basic: "Client secret in authorization header",
  client_secret_jwt: "Signed token using client secret",
};
const fieldExamples: Record<string, string> = {
  "Profile name": "Customer SSO with two sign-in tests",
  "Recipient display name": "Acme SSO setup",
  "Support URL": "https://support.example.com/sso",
  "Return URL": "https://app.example.com/settings/sso",
  "User attribute target": "email",
  "Mapping ID": "work-email",
  "Recipient label": "Work email",
  "OIDC claim": "email",
  "SAML attribute": "email",
};
const capabilityLabels: Record<MaintenanceCapability, string> = {
  CREDENTIAL_ROTATION: "Rotate credential",
  ENDPOINTS: "Edit endpoints",
  DISPLAY_NAME: "Edit display name",
  PROFILE_MAPPINGS: "Edit user field mappings",
  CERTIFICATE_ADD: "Add signing certificate",
  CERTIFICATE_REPLACE: "Replace signing certificate",
  CERTIFICATE_RETIRE: "Retire signing certificate",
};
type ProfileWorkspaceProps = { api: AdminApi };
// Changing the realm API must discard the previous editor and its pending requests.
const workspaceScopes = new WeakMap<AdminApi, number>();
let nextWorkspaceScope = 0;
export function ProfileWorkspace(props: ProfileWorkspaceProps) {
  if (!workspaceScopes.has(props.api)) workspaceScopes.set(props.api, ++nextWorkspaceScope);
  return <ProfileWorkspaceForm key={workspaceScopes.get(props.api)} {...props} />;
}
function ProfileWorkspaceForm({ api }: ProfileWorkspaceProps) {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([]);
  const [settings, setSettings] = useState<ProfileSettings>();
  const [draft, setDraft] = useState<ProfileView | "new">();
  const [editorOpen, setEditorOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [policy, setPolicy] = useState<SetupPolicy>(blankPolicy);
  const [defaultDays, setDefaultDays] = useState("7");
  const [maximumDays, setMaximumDays] = useState("30");
  const [error, setError] = useState<string>();
  const [discoveryError, setDiscoveryError] = useState<string>();
  const [status, setStatus] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [profilesLoading, setProfilesLoading] = useState(true);
  const instanceScope = api.profileScope === "INSTANCE";
  const readOnly = !!draft && draft !== "new" && draft.scope === "INSTANCE" && !instanceScope;
  const configuredDefault = profiles.find((profile) => profile.id === settings?.defaultProfileId);
  const staleDefault =
    !!settings?.defaultProfileId &&
    (configuredDefault
      ? !configuredDefault.enabled || (configuredDefault.scope !== "INSTANCE" && configuredDefault.revision !== settings.defaultProfileRevision)
      : !profilesLoading);
  const validation = useOwnerValidation({
    ...policyFieldErrors(policy, settings?.effectiveCompletionOrigins ?? settings?.completionOrigins),
    "profile-name": !plainText(name.trim(), 80)
      ? "Profile name must contain 1 to 80 characters without markup or control characters."
      : undefined,
  });
  const [logoError, setLogoError] = useState<string>();
  const textField = (
    label: string,
    value: string | number,
    onChange: (value: string) => void,
    type = "text",
    id?: string,
    hint?: string,
    inheritedUrl?: string | null,
  ) => {
    const fieldId =
      id ??
      (
        {
          "Profile name": "profile-name",
          "Default link lifetime (days)": "profile-default-ttl",
          "Maximum link lifetime (days)": "profile-max-ttl",
          "Brand name": "profile-brand-name",
          "Accent and button color": "profile-accent",
          "Header color": "profile-header-color",
          "Welcome heading (optional)": "profile-welcome-heading",
          "Support URL": "profile-supportUrl",
          "Return URL": "profile-returnUrl",
        } as Record<string, string>
      )[label];
    return (
      <div className="sso-field sso-bottom">
        <div className="sso-profile-field-label">
          <label htmlFor={fieldId}>{label}</label>
          {hint && <ContextHelp label={label.toLowerCase()}>{hint}</ContextHelp>}
        </div>
        <input
          {...validation.props(fieldId, type === "url" ? `${fieldId}-hint` : undefined)}
          className="sso-input"
          aria-label={label}
          type={type}
          step={type === "number" ? "any" : undefined}
          placeholder={type === "url" ? inheritedUrl ?? "Blank inherits realm or instance default" : fieldExamples[label]}
          value={value}
          onChange={(event) => {
            setStatus(undefined);
            onChange(event.target.value);
          }}
        />
        {type === "url" && <p id={`${fieldId}-hint`} className="sso-field-hint">{inheritedUrl ? `Blank inherits default: ${inheritedUrl}` : "Blank inherits realm or instance defaults when configured."}</p>}
        <OwnerFieldError id={fieldId} errors={validation.errors} />
      </div>
    );
  };
  const request = useRef(0);
  const discoveryRequest = useRef(0);
  const lifetime = useRef(0);
  const refresh = useCallback(async () => {
    const version = ++discoveryRequest.current;
    setProfilesLoading(true);
    setDiscoveryError(undefined);
    try {
      const [list, ownerSettings] = await Promise.all([
        loadAllPages(
          (first, max) => api.listProfiles(undefined, true, first, max),
          () => version === discoveryRequest.current,
        ),
        api.getProfileSettings(),
      ]);
      if (version !== discoveryRequest.current) return;
      setProfiles(list);
      setSettings(ownerSettings);
    } catch (reason) {
      if (version === discoveryRequest.current)
        setDiscoveryError(safeAdminError(reason, "Could not load profiles."));
    } finally {
      if (version === discoveryRequest.current) setProfilesLoading(false);
    }
  }, [api]);
  useEffect(() => {
    void refresh();
    const activeRequest = request;
    const activeDiscovery = discoveryRequest;
    const activeLifetime = lifetime;
    return () => {
      activeRequest.current++;
      activeDiscovery.current++;
      activeLifetime.current++;
    };
  }, [refresh]);
  const change = (transform: (current: SetupPolicy) => void) => {
    setStatus(undefined);
    setPolicy((current) => {
      const next = structuredClone(current);
      transform(next);
      return next;
    });
  };
  const select = async (id: string) => {
    setEditorOpen(true);
    setDraft(undefined);
    setSaving(false);
    setBusy(true);
    setError(undefined);
    setStatus(undefined);
    setLogoError(undefined);
    validation.reset();
    const version = ++request.current;
    try {
      const profile = await api.getProfile(id);
      if (version !== request.current) return;
      setDraft(profile);
      setName(profile.name);
      setEnabled(profile.enabled);
      setPolicy({
        ...structuredClone(profile.policy),
        allowedOidcAuthMethods: profile.policy.allowedOidcAuthMethods.filter(method => method !== "private_key_jwt"),
        domains: { verificationRequired: false, routingPublicationAllowed: false },
      });
      setDefaultDays(String(profile.policy.defaultTtlSeconds / 86400));
      setMaximumDays(String(profile.policy.maxTtlSeconds / 86400));
    } catch (reason) {
      if (version === request.current) setError(safeAdminError(reason, "Could not open profile."));
    } finally {
      if (version === request.current) setBusy(false);
    }
  };
  const closeEditor = () => {
    if (saving) return;
    request.current++;
    setEditorOpen(false);
    setDraft(undefined);
    setBusy(false);
    setError(undefined);
    setLogoError(undefined);
    setStatus(undefined);
    validation.reset();
  };
  const saveProfile = async () => {
    if (!draft || saving || readOnly) return;
    if (!validation.validate()) return;
    const activeLifetime = lifetime.current;
    const version = ++request.current;
    setBusy(true);
    setSaving(true);
    setError(undefined);
    setStatus(undefined);
    try {
      const result =
        draft === "new"
          ? await api.createProfile(name.trim(), policy)
          : draft
            ? await api.updateProfile(draft.id, name.trim(), enabled, draft.version, policy)
            : undefined;
      if (!result || activeLifetime !== lifetime.current) return;
      const summary: ProfileSummary = {
        id: result.id,
        name: result.name,
        enabled: result.enabled,
        version: result.version,
        revision: result.revision,
        scope: result.scope,
      };
      setProfiles((current) =>
        current.some((profile) => profile.id === result.id)
          ? current.map((profile) =>
              profile.id === result.id && profile.version <= result.version ? summary : profile,
            )
          : [summary, ...current],
      );
      void refresh();
      // A stale editor response must not close the current dialog.
      if (version !== request.current) return;
      setEditorOpen(false);
      setDraft(undefined);
      setStatus(`Profile "${result.name}" saved.`);
    } catch (reason) {
      if (version === request.current) setError(safeAdminError(reason, "Could not save profile."));
    } finally {
      if (version === request.current) {
        setBusy(false);
        setSaving(false);
      }
    }
  };
  const upload = async (file?: File) => {
    if (!file) return;
    if (!["image/png", "image/jpeg"].includes(file.type) || file.size === 0 || file.size > 262144) {
      setLogoError(
        "Choose one static PNG or JPEG up to 256 KiB, with dimensions up to 2048 x 2048 pixels.",
      );
      document.getElementById("profile-logo")?.focus();
      return;
    }
    const version = ++request.current;
    setLogoError(undefined);
    setBusy(true);
    setError(undefined);
    try {
      const asset = await api.uploadBrandAsset(file);
      if (version !== request.current) return;
      change((current) => {
        current.branding.logoAssetId = asset.id;
      });
      setStatus("Logo uploaded. Save the profile to use it.");
    } catch (reason) {
      if (version === request.current) {
        setLogoError(
          safeAdminError(
            reason,
            "Upload failed. Choose one static PNG or JPEG up to 256 KiB and 2048 x 2048 pixels.",
          ),
        );
        document.getElementById("profile-logo")?.focus();
      }
    } finally {
      if (version === request.current) setBusy(false);
    }
  };
  const toggleProtocol = (protocol: Protocol, checked: boolean) =>
    change((current) => {
      current.allowedProtocols = checked
        ? [...new Set([...current.allowedProtocols, protocol])]
        : current.allowedProtocols.filter((item) => item !== protocol);
      current.allowedProviderIds = current.allowedProtocols.map((item) => `generic-${item}`);
    });
  const updateMapping = (index: number, transform: (rule: MappingRule) => void) =>
    change((current) => transform(current.mappings[index]));
  const mappingSource = (index: number, protocol: Protocol) => {
    const rule = policy.mappings[index];
    return protocol === "oidc" ? (
      textField(
        "OIDC claim",
        rule.defaultSourceByProtocol.oidc?.name ?? "",
        (value) =>
          updateMapping(index, (item) => {
            if (!value) delete item.defaultSourceByProtocol.oidc;
            else
              item.defaultSourceByProtocol.oidc = {
                kind: "OIDC_CLAIM",
                name: value,
              };
          }),
        "text",
        `mapping-${index}-oidc`,
        "The claim name or URI, such as email, not a user's email address. The provider supplies the value at sign-in.",
      )
    ) : (
      <>
        {textField(
          "SAML attribute",
          rule.defaultSourceByProtocol.saml?.name ?? "",
          (value) =>
            updateMapping(index, (item) => {
              if (!value) delete item.defaultSourceByProtocol.saml;
              else
                item.defaultSourceByProtocol.saml = {
                  kind:
                    item.defaultSourceByProtocol.saml?.kind === "SAML_ATTRIBUTE_FRIENDLY_NAME"
                      ? "SAML_ATTRIBUTE_FRIENDLY_NAME"
                      : "SAML_ATTRIBUTE_NAME",
                  name: value,
                };
            }),
          "text",
          `mapping-${index}-saml`,
          "The attribute name from the SAML assertion, such as email, not a user's email address. The provider supplies the value at sign-in.",
        )}
        <label className="sso-field">
          SAML source uses
          <select
            className="sso-input"
            aria-label="SAML source uses"
            value={rule.defaultSourceByProtocol.saml?.kind ?? "SAML_ATTRIBUTE_NAME"}
            onChange={(e) =>
              updateMapping(index, (item) => {
                if (item.defaultSourceByProtocol.saml) {
                  item.defaultSourceByProtocol.saml.kind = e.target.value as
                    | "SAML_ATTRIBUTE_NAME"
                    | "SAML_ATTRIBUTE_FRIENDLY_NAME";
                }
              })
            }
          >
            <option value="SAML_ATTRIBUTE_NAME">Attribute name</option>
            <option value="SAML_ATTRIBUTE_FRIENDLY_NAME">Friendly name</option>
          </select>
        </label>
      </>
    );
  };

  return (
    <section className="sso-workspace" aria-label="Setup profiles">
      <div className="sso-row sso-between sso-profile-heading">
        <div className="sso-section-heading">
          <Title headingLevel="h2" size="xl">
            {instanceScope ? "Instance profiles" : "Setup profiles"}
          </Title>
          <ContextHelp label="saved profile versions">
            Profiles are reusable rules for protocols, expiry, testing, user fields, branding and
            allowed updates. Existing links keep the rules they were created with. Saved changes are
            available for new links.
          </ContextHelp>
        </div>
        <Button
          onClick={() => {
            request.current++;
            setBusy(false);
            setSaving(false);
            setEditorOpen(true);
            validation.reset();
            setLogoError(undefined);
            setDraft("new");
            setName("");
            setEnabled(true);
            setPolicy(blankPolicy());
            setDefaultDays("7");
            setMaximumDays("30");
            setError(undefined);
            setStatus(undefined);
          }}
        >
          New profile
        </Button>
      </div>
      <div className="sso-profile-intro">
        <p>
          {instanceScope ? "Reuse these invitation rules in any realm. " : "Profiles are reusable invitation rules. "}
          New setup links save a copy; later profile edits do not change existing invitations.
        </p>
      </div>
      {settings && (
        <p className="sso-profile-default">
          {settings.defaultProfileId
            ? `Default: ${configuredDefault?.name ?? "Unavailable profile"}`
            : settings.inheritedDefaultProfileId
              ? `Inherited default: ${settings.inheritedDefaultProfileName ?? "Unavailable instance profile"}`
              : "Standard rules (no profile)"}
          <ContextHelp label="default profile rules">
            New links use this default when no profile is chosen. Shared defaults follow the latest
            enabled revision. After editing a realm default profile, select its new revision in
            Settings. Existing invitations keep their rules.
          </ContextHelp>
        </p>
      )}
      {staleDefault && (
        <Alert
          variant="warning"
          isInline
          role="alert"
          title="Default profile needs attention"
          className="sso-bottom"
        >
          <p>
            The default still uses revision {settings!.defaultProfileRevision}. New links cannot use
            this default until you choose the latest revision of an enabled profile in Realm
            settings. Existing links keep their current rules.
          </p>
        </Alert>
      )}
      {discoveryError && (
        <Alert
          variant="danger"
          isInline
          title={discoveryError}
          role="alert"
          className="sso-bottom"
        />
      )}
      {!editorOpen && error && (
        <Alert variant="danger" isInline title={error} role="alert" className="sso-bottom" />
      )}
      {!editorOpen && status && (
        <p role="status" aria-live="polite">
          {status}
        </p>
      )}
      <div className="sso-saved-profiles" aria-busy={profilesLoading}>
        <Title headingLevel="h3" size="lg">
          Saved profiles
        </Title>
        {profilesLoading && <p role="status">Loading saved profiles…</p>}
        {profiles.length ? (
          <Table role="table" aria-label="Saved setup profiles" variant="compact">
            <Thead>
              <Tr>
                <Th>Profile</Th>
                <Th>Revision</Th>
                <Th>Availability</Th>
                <Th>Actions</Th>
              </Tr>
            </Thead>
            <Tbody>
              {profiles.map((profile) => (
                <Tr key={profile.id}>
                  <Td dataLabel="Profile">{profile.name}{profile.scope === "INSTANCE" && <span className="sso-profile-scope">Instance profile</span>}</Td>
                  <Td dataLabel="Revision">{profile.revision}</Td>
                  <Td dataLabel="Availability">{profile.enabled ? "Enabled" : "Disabled"}</Td>
                  <Td dataLabel="Actions">
                    <Button
                      variant="secondary"
                      onClick={() => void select(profile.id)}
                      aria-label={`${profile.scope === "INSTANCE" && !instanceScope ? "View" : "Edit"} ${profile.name}`}
                    >
                      {profile.scope === "INSTANCE" && !instanceScope ? "View" : "Edit"}
                    </Button>
                  </Td>
                </Tr>
              ))}
            </Tbody>
          </Table>
        ) : (
          !profilesLoading && (
            <p>No saved profiles yet. Choose New profile to create reusable invitation rules.</p>
          )
        )}
      </div>
      {editorOpen && (
        <Modal
          isOpen
          variant={ModalVariant.large}
          className="sso-theme sso-workspace sso-profile-editor"
          title={draft === "new" ? "New profile" : draft ? `${readOnly ? "View" : "Edit"} ${draft.name}` : "Edit profile"}
          onClose={closeEditor}
          actions={[
            ...(!readOnly ? [<Button
              key="save"
              variant="primary"
              onClick={() => void saveProfile()}
              isLoading={saving}
              isDisabled={busy || !draft}
            >
              Save profile
            </Button>] : []),
            <Button key="cancel" variant="link" onClick={closeEditor} isDisabled={saving}>
              {readOnly ? "Close" : "Cancel"}
            </Button>,
          ]}
        >
          {readOnly && <Alert variant="info" isInline title="Managed by an instance administrator." className="sso-bottom" />}
          {error && (
            <Alert variant="danger" isInline title={error} role="alert" className="sso-bottom" />
          )}
          {status && (
            <p role="status" aria-live="polite">
              {status}
            </p>
          )}
          {!draft ? (
            busy ? (
              <Spinner aria-label="Loading profile" />
            ) : null
          ) : (
            <>
              {draft !== "new" &&
                (draft.policy.domains.verificationRequired ||
                  draft.policy.domains.routingPublicationAllowed) && (
                  <Alert isInline variant="warning" title="Retired domain options">
                    Saving removes DNS rules from future invitations. Existing invitations keep
                    their saved rules and may need to be reissued.
                  </Alert>
                )}
              {draft !== "new" && draft.policy.allowedOidcAuthMethods.includes("private_key_jwt") && <Alert isInline variant="warning" title="Retired client authentication">Saving publishes a revision without private-key JWT. Choose a supported secret-based method and reissue affected invitations.</Alert>}
              <OwnerErrorSummary validation={validation} />
              <fieldset disabled={busy || readOnly}>
                <legend>
                  Profile details{" "}
                  <ContextHelp label="profile revisions">
                    Each save creates a new revision. Existing links keep the rules they were
                    created with.
                  </ContextHelp>
                </legend>
                {textField("Profile name", name, setName)}
                {draft !== "new" && (
                  <label className="sso-field sso-bottom">
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={(e) => {
                        setStatus(undefined);
                        setEnabled(e.target.checked);
                      }}
                    />{" "}
                    Enabled for new links
                  </label>
                )}
              </fieldset>
              <fieldset disabled={busy || readOnly} {...validation.props("profile-protocols")} tabIndex={-1}>
                <legend>Allowed connection protocols</legend>
                <OwnerFieldError id="profile-protocols" errors={validation.errors} />
                {(["saml", "oidc"] as const).map((protocol) => (
                  <label key={protocol} className="sso-right">
                    <input
                      type="checkbox"
                      checked={policy.allowedProtocols.includes(protocol)}
                      onChange={(e) => toggleProtocol(protocol, e.target.checked)}
                    />{" "}
                    {protocol.toUpperCase()}
                  </label>
                ))}
              </fieldset>
              <fieldset
                disabled={busy || readOnly}
                className="sso-top"
                {...validation.props("profile-auth")}
                tabIndex={-1}
              >
                <legend>
                  OIDC client authentication{" "}
                  <ContextHelp label="OIDC client authentication">
                    A client secret is an application password issued by the customer's OIDC
                    provider. The recipient enters it during setup. Profiles store allowed
                    authentication methods, not passwords. Keep the default methods unless your
                    provider requires a different one.
                  </ContextHelp>
                </legend>
                <OwnerFieldError id="profile-auth" errors={validation.errors} />
                {methods.map((method) => (
                  <label key={method} className="sso-field">
                    <input
                      type="checkbox"
                      checked={policy.allowedOidcAuthMethods.includes(method)}
                      onChange={(e) =>
                        change((current) => {
                          current.allowedOidcAuthMethods = e.target.checked
                            ? [...current.allowedOidcAuthMethods, method]
                            : current.allowedOidcAuthMethods.filter((item) => item !== method);
                        })
                      }
                    />{" "}
                    {methodLabels[method]}
                  </label>
                ))}
              </fieldset>
              <fieldset disabled={busy || readOnly}>
                <legend>
                  Link lifetime and sign-in checks{" "}
                  <ContextHelp label="link lifetime">
                    Link creators can choose an expiry up to this maximum. Use days; 0.5 means 12
                    hours. The supported range is 1 second to 30 days.
                  </ContextHelp>
                </legend>
                <div className="sso-field-grid">
                  {textField(
                    "Default link lifetime (days)",
                    defaultDays,
                    (value) => {
                      setDefaultDays(value);
                      change((current) => {
                        current.defaultTtlSeconds = Math.round(Number(value) * 86400);
                      });
                    },
                    "number",
                  )}
                  {textField(
                    "Maximum link lifetime (days)",
                    maximumDays,
                    (value) => {
                      setMaximumDays(value);
                      change((current) => {
                        current.maxTtlSeconds = Math.round(Number(value) * 86400);
                      });
                    },
                    "number",
                  )}
                </div>
                <div className="sso-profile-checkbox-row">
                  <label className="sso-field">
                    <input
                      type="checkbox"
                      checked={policy.requireTwoSuccessfulTests}
                      disabled={policy.maintenanceCapabilities.length > 0}
                      onChange={(e) =>
                        change((current) => {
                          current.requireTwoSuccessfulTests = e.target.checked;
                        })
                      }
                    />{" "}
                    Require two successful sign-in tests
                  </label>
                  <ContextHelp label="two successful sign-in tests">
                    The recipient must sign in twice with the same identity-provider account before
                    activation. Links using this profile cannot skip these tests. Allowing
                    connection updates makes this requirement mandatory.
                  </ContextHelp>
                </div>
                <label className="sso-field">
                  <input
                    type="checkbox"
                    checked={policy.allowDraftCorrections}
                    onChange={(e) =>
                      change((current) => {
                        current.allowDraftCorrections = e.target.checked;
                      })
                    }
                  />{" "}
                  Allow recipient draft corrections
                </label>
              </fieldset>
              <fieldset disabled={busy || readOnly} {...validation.props("profile-mappings")} tabIndex={-1}>
                <legend>
                  User field mappings{" "}
                  <ContextHelp label="identity mappings">
                    These extra mappings fill Keycloak user fields. Account matching uses the
                    provider's stable user ID; a username mapping only sets the local username.
                    Custom fields must exist in each destination realm. New connection links also require approval under realm Settings → Approved custom fields.
                    For new connections, unavailable optional defaults are omitted; unavailable required fields prevent link creation. For SAML usernames,
                    use the exact attribute name.
                  </ContextHelp>
                </legend>
                <p>
                  Configured sources prefill the setup form; the provider supplies their values at
                  sign-in. Recipients may change a source only if allowed, and may omit optional
                  mappings. Keycloak destinations stay fixed for recipients.
                </p>
                <OwnerFieldError id="profile-mappings" errors={validation.errors} />
                {policy.mappings.length === 0 && (
                  <div className="sso-notice sso-bottom">
                    <h4>No extra user field mappings</h4>
                    <p>
                      Sign-in still uses the provider's stable account ID. Add a mapping when you
                      need to fill an extra Keycloak user field.
                    </p>
                  </div>
                )}
                {policy.mappings.map((rule, index) => (
                  <div key={index} className="sso-record sso-bottom">
                    <div className="sso-row sso-between">
                      <h4>{rule.label || `Mapping ${index + 1}`}</h4>
                      <Button
                        variant="secondary"
                        onClick={() =>
                          change((current) => {
                            current.mappings.splice(index, 1);
                          })
                        }
                      >
                        Remove {rule.label || `field ${index + 1}`} mapping
                      </Button>
                    </div>
                    <div className="sso-mapping-grid">
                      <div>
                        <strong>Provider source</strong>
                        {policy.allowedProtocols.includes("oidc") && mappingSource(index, "oidc")}
                        {policy.allowedProtocols.includes("saml") && mappingSource(index, "saml")}
                      </div>
                      <div>
                        <strong>Keycloak destination</strong>
                        {textField(
                          "User attribute target",
                          rule.target,
                          (value) =>
                            updateMapping(index, (item) => {
                              item.target = value;
                            }),
                          "text",
                          `mapping-${index}-target`,
                          "Local user field, for example email, firstName, lastName or a declared custom attribute. Recipients cannot change this destination.",
                        )}
                        <div className="sso-profile-checkbox-row">
                          <label className="sso-field">
                            <input
                              type="checkbox"
                              checked={rule.required}
                              onChange={(e) =>
                                updateMapping(index, (item) => {
                                  item.required = e.target.checked;
                                })
                              }
                            />{" "}
                            Required
                          </label>
                          <ContextHelp label={`required ${rule.label || "mapping"}`}>
                            Recipients cannot omit this mapping. Supply a source name for each
                            allowed protocol; the provider must supply its value during sign-in tests.
                          </ContextHelp>
                        </div>
                        <div className="sso-profile-checkbox-row">
                          <label className="sso-field">
                            <input
                              type="checkbox"
                              checked={rule.sourceEditable}
                              onChange={(e) =>
                                updateMapping(index, (item) => {
                                  item.sourceEditable = e.target.checked;
                                })
                              }
                            />{" "}
                            Recipient may edit source
                          </label>
                          <ContextHelp label={`editable source for ${rule.label || "mapping"}`}>
                            Allow recipients to change the claim or attribute name prefilled in the
                            form. This changes where a value comes from, not the user's actual value.
                            The destination user field stays fixed.
                          </ContextHelp>
                        </div>
                      </div>
                    </div>
                    {(["oidc", "saml"] as const).some(
                      (protocol) => !policy.allowedProtocols.includes(protocol),
                    ) && (
                      <details
                        ref={(node) => {
                          if (
                            node &&
                            (["oidc", "saml"] as const).some(
                              (protocol) =>
                                !policy.allowedProtocols.includes(protocol) &&
                                validation.errors[`mapping-${index}-${protocol}`],
                            )
                          )
                            node.open = true;
                        }}
                      >
                        <summary>Sources for disabled protocols</summary>
                        <p>
                          These sources are retained for reuse if you enable the protocol again.
                          They are still validated when you save. Correct a saved source or clear
                          its name to remove it.
                        </p>
                        <div className="sso-field-grid">
                          {(["oidc", "saml"] as const)
                            .filter((protocol) => !policy.allowedProtocols.includes(protocol))
                            .map((protocol) => (
                              <div key={protocol}>
                                <strong>{protocol.toUpperCase()} (disabled)</strong>
                                {mappingSource(index, protocol)}
                              </div>
                            ))}
                        </div>
                      </details>
                    )}
                    <details
                      ref={(node) => {
                        if (
                          node &&
                          (validation.errors[`mapping-${index}-id`] ||
                            validation.errors[`mapping-${index}-label`])
                        )
                          node.open = true;
                      }}
                    >
                      <summary>Rule ID and recipient label</summary>
                      <div className="sso-field-grid">
                        {textField(
                          "Mapping ID",
                          rule.id,
                          (value) =>
                            updateMapping(index, (item) => {
                              item.id = value;
                            }),
                          "text",
                          `mapping-${index}-id`,
                          "Unique policy rule ID, up to 64 characters. This identifies the rule, not a user field.",
                        )}
                        {textField(
                          "Recipient label",
                          rule.label,
                          (value) =>
                            updateMapping(index, (item) => {
                              item.label = value;
                            }),
                          "text",
                          `mapping-${index}-label`,
                          "Display label shown to the recipient, up to 80 characters.",
                        )}
                      </div>
                    </details>
                  </div>
                ))}
                <Button
                  variant="secondary"
                  onClick={() =>
                    change((current) => {
                      current.mappings = [...current.mappings, newCustomMapping(current.mappings)];
                    })
                  }
                >
                  Add mapping
                </Button>
              </fieldset>
              <fieldset disabled={busy || readOnly}>
                <legend>
                  Setup page branding{" "}
                  <ContextHelp label="recipient branding">
                    Applies to new invitations using this profile. Instance profiles can be shared
                    across realms. Sign-in pages keep their provider's theme.
                  </ContextHelp>
                </legend>
                {textField("Brand name", policy.branding.name, (value) =>
                  change((current) => {
                    current.branding.name = value;
                  }),
                )}
                <div className="sso-profile-colors">
                  {textField(
                    "Accent and button color",
                    policy.branding.accent,
                    (value) =>
                      change((current) => {
                        current.branding.accent = value;
                      }),
                    "color",
                  )}
                  {textField(
                    "Header color",
                    policy.branding.headerColor ?? "#26292C",
                    (value) => change((current) => { current.branding.headerColor = value; }),
                    "color", undefined, "Header text switches to black or white for readability. Choose a logo that suits this background.",
                  )}
                </div>
                {textField("Welcome heading (optional)", policy.branding.welcomeHeading ?? "", (value) =>
                  change((current) => { current.branding.welcomeHeading = value || null; }),
                  "text", undefined, "Shown above the setup steps. Leave blank to use the standard heading.",
                )}
                <div className="sso-field sso-bottom">
                  <div className="sso-profile-field-label">
                    <label htmlFor="profile-welcome-text">Welcome message (optional)</label>
                    <ContextHelp label="welcome message">A short message above the steps, up to 500 characters. Leave blank for the standard message. Technical instructions stay the same.</ContextHelp>
                  </div>
                  <textarea
                    {...validation.props("profile-welcome-text")}
                    id="profile-welcome-text"
                    className="sso-input"
                    rows={3}
                    aria-label="Welcome message (optional)"
                    value={policy.branding.welcomeText ?? ""}
                    onChange={(event) => change((current) => {
                      current.branding.welcomeText = event.target.value || null;
                    })}
                  />
                  <OwnerFieldError id="profile-welcome-text" errors={validation.errors} />
                </div>
                <div className="sso-field sso-bottom">
                  <label htmlFor="profile-introduction">Introduction (optional)</label>
                  <textarea
                    {...validation.props("profile-introduction", "profile-introduction-hint")}
                    className="sso-input"
                    rows={4}
                    maxLength={2000}
                    value={policy.branding.introduction ?? ""}
                    onChange={(event) => {
                      const value = event.target.value;
                      change((current) => {
                        if (value.trim()) current.branding.introduction = value;
                        else delete current.branding.introduction;
                      });
                    }}
                  />
                  <p className="sso-field-hint" id="profile-introduction-hint">
                    Shown before setup starts. Enter plain text, separate paragraphs with a blank line, and use
                    HTTPS URLs for clickable links.{" "}
                    <span aria-live="polite">{(policy.branding.introduction ?? "").length} / 2000 characters</span>
                  </p>
                  <OwnerFieldError id="profile-introduction" errors={validation.errors} />
                </div>
                <div className="sso-field sso-bottom">
                  <div className="sso-profile-field-label">
                    <label htmlFor="profile-logo">Logo image</label>
                    <ContextHelp label="logo image">Use a static PNG or JPEG up to 256 KiB and 2048 × 2048 pixels. Choose a logo that is clear against the header color. Transparent PNGs display without a background box.</ContextHelp>
                  </div>
                  <input
                    id="profile-logo"
                    aria-invalid={!!logoError}
                    aria-describedby={
                      logoError ? "profile-logo-hint profile-logo-error" : "profile-logo-hint"
                    }
                    type="file"
                    accept="image/png,image/jpeg"
                    onChange={(event) => void upload(event.target.files?.[0])}
                  />
                </div>
                <p className="pf-v5-u-screen-reader" id="profile-logo-hint">
                  Use one static PNG or JPEG up to 256 KiB, with maximum dimensions of 2048 x 2048
                  pixels. The server validates and sanitizes the image.
                </p>
                {logoError && (
                  <p id="profile-logo-error" className="sso-field-error" role="alert">
                    {logoError}
                  </p>
                )}
                {policy.branding.logoAssetId && (
                  <p>
                    Uploaded logo selected.{" "}
                    <Button
                      variant="link"
                      onClick={() =>
                        change((current) => {
                          current.branding.logoAssetId = null;
                        })
                      }
                    >
                      Remove logo
                    </Button>
                  </p>
                )}
              </fieldset>
              <fieldset disabled={busy || readOnly}>
                <legend>
                  Optional links after setup{" "}
                  <ContextHelp label="links after setup">
                    Support opens help; Return opens the customer’s application after successful activation.
                    Blank fields inherit realm or instance defaults. Use HTTPS URLs without query parameters, fragments or credentials.
                  </ContextHelp>
                </legend>
                {textField(
                  "Support URL",
                  policy.completion.supportUrl ?? "",
                  (value) =>
                    change((current) => {
                      current.completion.supportUrl = value || null;
                    }),
                  "url",
                  undefined,
                  'Opens help after successful activation. Blank inherits realm or instance defaults.',
                  settings?.supportUrl ?? settings?.inheritedSupportUrl,
                )}
                {textField(
                  "Return URL",
                  policy.completion.returnUrl ?? "",
                  (value) =>
                    change((current) => {
                      current.completion.returnUrl = value || null;
                    }),
                  "url",
                  undefined,
                  'Returns to the customer’s application after successful activation. Blank inherits realm or instance defaults.',
                  settings?.returnUrl ?? settings?.inheritedReturnUrl,
                )}
              </fieldset>
              <fieldset
                disabled={busy || readOnly}
                className="sso-top"
                {...validation.props("profile-maintenance")}
                tabIndex={-1}
              >
                <legend>
                  Allowed connection updates{" "}
                  <ContextHelp label="connection update rules">
                    Choose what an update link may change. These updates require two successful
                    sign-in tests. The connection identity and username source stay fixed.
                  </ContextHelp>
                </legend>
                <OwnerFieldError id="profile-maintenance" errors={validation.errors} />
                {MAINTENANCE_CAPABILITIES.map((capability) => (
                  <label key={capability} className="sso-field">
                    <input
                      type="checkbox"
                      checked={policy.maintenanceCapabilities.includes(capability)}
                      onChange={(e) =>
                        change((current) => {
                          current.maintenanceCapabilities = e.target.checked
                            ? [...current.maintenanceCapabilities, capability]
                            : current.maintenanceCapabilities.filter((item) => item !== capability);
                          if (current.maintenanceCapabilities.length)
                            current.requireTwoSuccessfulTests = true;
                        })
                      }
                    />{" "}
                    {capabilityLabels[capability]}
                  </label>
                ))}
              </fieldset>
            </>
          )}
        </Modal>
      )}
    </section>
  );
}
