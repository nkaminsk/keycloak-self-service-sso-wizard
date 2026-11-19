import { Alert, Button, Card, CardBody, Modal, ModalVariant, Title } from "@patternfly/react-core";
import { useCallback, useEffect, useRef, useState } from "react";
import { AdminApiError, safeAdminError, type AdminApi } from "./api";
import { ContextHelp } from "./ContextHelp";
import { OwnerErrorSummary, OwnerFieldError } from "./OwnerFormErrors";
import { completionUrlError, useOwnerValidation, webhookUrlError } from "./ownerValidation";
import { CatalogueControls } from "../../shared-ui/CataloguePage";
import { useOwnerProfilePage } from "./ownerProfilePage";
import type { PluginConfiguration, ProfileSettings } from "./types";

const scopeKeys = new WeakMap<AdminApi, number>();
let nextScope = 0;
export function PluginSettingsWorkspace({ api }: { api: AdminApi }) {
  if (!scopeKeys.has(api)) scopeKeys.set(api, ++nextScope);
  return <PluginSettingsForm key={scopeKeys.get(api)} api={api} />;
}
function PluginSettingsForm({ api }: { api: AdminApi }) {
  const [configuration, setConfiguration] = useState<PluginConfiguration>();
  const [settings, setSettings] = useState<ProfileSettings>();
  const [approvedFields, setApprovedFields] = useState<string[]>([]);
  const [pendingField, setPendingField] = useState("");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState<string>();
  const [error, setError] = useState<string>();
  const [status, setStatus] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [stale, setStale] = useState(false);
  const request = useRef(0);
  const defaultsValidation = useOwnerValidation({
    "realm-support-url": settings?.supportUrl ? completionUrlError(settings.supportUrl) : undefined,
    "realm-return-url": settings?.returnUrl ? completionUrlError(settings.returnUrl) : undefined,
  });
  const notificationValidation = useOwnerValidation({
    "notification-url": webhookUrlError(
      url.trim(),
      configuration?.deployment.approvedNotificationOrigins ?? [],
    ),
  });
  const reload = useCallback(async () => {
    const version = ++request.current;
    setLoading(true);
    setError(undefined);
    setSecret(undefined);
    setStatus(undefined);
    try {
      const config = await api.getConfiguration();
      if (version !== request.current) return;
      setConfiguration(config);
      setSettings(config.profileSettings);
      setApprovedFields(config.profileSettings.approvedMappingFields ?? []);
      setPendingField("");
      setUrl(config.notification.url ?? "");
      setStale(false);
    } catch (reason) {
      if (version === request.current)
        setError(safeAdminError(reason, "Could not load plugin settings. Reload to try again."));
    } finally {
      if (version === request.current) setLoading(false);
    }
  }, [api]);
  useEffect(() => {
    void reload();
    const active = request;
    return () => {
      active.current++;
    };
  }, [reload]);
  const directory = useOwnerProfilePage(api, settings?.defaultProfileId);
  const { pinned, options: profiles } = directory;
  const invalidDefault =
    !!settings?.defaultProfileId &&
    (!pinned?.enabled || (pinned.scope !== "INSTANCE" && pinned.revision !== settings.defaultProfileRevision));
  const saveDefaults = async () => {
    if (!settings || invalidDefault) return;
    if (!defaultsValidation.validate()) {
      setAdvancedOpen(true);
      return;
    }
    const version = request.current;
    setBusy(true);
    setError(undefined);
    setStatus(undefined);
    const next = {
      completionOrigins: settings.completionOrigins,
      defaultProfileId: settings.defaultProfileId,
      defaultProfileRevision: settings.defaultProfileRevision,
      supportUrl: settings.supportUrl?.trim() || null,
      returnUrl: settings.returnUrl?.trim() || null,
    };
    try {
      await api.saveProfileSettings(next);
      if (version !== request.current) return;
      setSettings(current => current && { ...current, ...next });
      setStatus("Setup defaults saved. New invitations use these defaults.");
    } catch (reason) {
      if (version === request.current)
        setError(safeAdminError(reason, "Could not save setup defaults."));
    } finally {
      if (version === request.current) setBusy(false);
    }
  };
  const saveMappingFields = async () => {
    const version = request.current;
    setBusy(true); setError(undefined); setStatus(undefined);
    try {
      await api.saveMappingFields([...approvedFields].sort());
      if (version !== request.current) return;
      setSettings(current => current && { ...current, approvedMappingFields: [...approvedFields] });
      setStatus("Approved fields saved. New invitations use this list.");
    } catch (reason) {
      if (version === request.current) setError(safeAdminError(reason, "Could not save approved fields. Reload and try again."));
    } finally {
      if (version === request.current) setBusy(false);
    }
  };
  const saveNotification = async (disable = false) => {
    if (!configuration || stale || (!disable && !notificationValidation.validate())) return;
    const version = request.current;
    setBusy(true);
    setError(undefined);
    setStatus(undefined);
    setSecret(undefined);
    try {
      const result = await api.saveNotification({
        expectedId: configuration.notification.id,
        expectedRevision: configuration.notification.revision,
        url: disable ? null : url.trim(),
      });
      if (version !== request.current) return;
      setConfiguration((current) => current && { ...current, notification: result.notification });
      setUrl(result.notification.url ?? "");
      setSecret(result.secret ?? undefined);
      setStatus(
        disable
          ? "Backend notification disabled. Existing queued deliveries keep their original destination."
          : "Backend notification saved.",
      );
    } catch (reason) {
      if (version !== request.current) return;
      if (reason instanceof AdminApiError && reason.status === 412) {
        setStale(true);
        setError(
          "The notification changed. Reload settings before saving again. Your entered URL is preserved until reload.",
        );
      } else {
        setError(safeAdminError(reason, "Could not save backend notification."));
      }
    } finally {
      if (version === request.current) setBusy(false);
    }
  };
  const deployment = configuration?.deployment;
  return (
    <section
      className="sso-workspace sso-plugin-settings"
      aria-label="Realm settings"
      aria-busy={loading}
    >
      <div className="sso-row sso-between sso-bottom">
        <div className="sso-section-heading">
          <Title headingLevel="h2" size="xl">
            Realm settings
          </Title>
          <ContextHelp label="live and deployment settings">
            These saved settings apply to this realm. Edit reusable invitation rules under
            Profiles. Infrastructure, trust policy and resource ceilings are controlled by the
            deployment operator.
          </ContextHelp>
        </div>
        <Button
          variant="secondary"
          onClick={() => {
            defaultsValidation.reset();
            notificationValidation.reset();
            void reload();
            void directory.reload();
          }}
          isDisabled={busy || loading}
        >
          Reload settings
        </Button>
      </div>
      <p>
        Defaults and optional settings apply to {configuration ? <strong>{configuration.realmName}</strong> : "the selected realm"}.
      </p>
      {error && <Alert role="alert" isInline variant="danger" title={error} />}
      {status && (
        <p role="status" aria-live="polite">
          {status}
        </p>
      )}
      {loading && <p role="status">Loading realm settings…</p>}
      {configuration && settings && deployment && (
        <>
          <Card className="sso-top-lg">
            <CardBody>
              <div className="sso-section-heading">
                <Title headingLevel="h3" size="lg">
                  Default profile
                </Title>
                <ContextHelp label="default profile">
                  Choose this realm's fallback or inherit the instance default. Shared profiles follow their latest revision. Existing links keep
                  their saved rules, even when the default or the profile changes.
                </ContextHelp>
              </div>
              <p>
                Used for new links when no profile is explicitly selected. Existing invitations
                keep their saved profile rules.
              </p>
              <OwnerErrorSummary validation={defaultsValidation} />
              <label className="sso-field sso-top">
                Default profile
                <select
                  className="sso-input"
                  aria-label="Default profile"
                  value={settings.defaultProfileId ?? ""}
                  disabled={busy || loading}
                  onChange={(event) => {
                    const profile = profiles.find((item) => item.id === event.target.value);
                    setSettings(
                      (current) =>
                        current && {
                          ...current,
                          defaultProfileId: profile?.id ?? null,
                          defaultProfileRevision: profile?.revision ?? null,
                        },
                    );
                  }}
                >
                  <option value="">{settings.inheritedDefaultProfileId ? `Inherit instance default: ${settings.inheritedDefaultProfileName ?? "Unavailable profile"}` : "Standard rules (no profile)"}</option>
                  {invalidDefault && (
                    <option value={settings.defaultProfileId ?? ""}>
                      Default needs attention · revision {settings.defaultProfileRevision}
                    </option>
                  )}
                  {profiles
                    .filter(
                      (profile) =>
                        profile.enabled &&
                        (!invalidDefault || profile.id !== settings.defaultProfileId),
                    )
                    .map((profile) => (
                      <option key={profile.id} value={profile.id}>
                        {profile.name}{profile.scope === "INSTANCE" ? " · Instance profile" : ""} · revision {profile.revision}
                      </option>
                    ))}
                </select>
              </label>
              <CatalogueControls label="default profiles" page={directory.page} rows={directory.rows} disabled={busy} />
              {directory.error && <Alert variant="danger" isInline title={directory.error} />}
              {invalidDefault && (
                <div className="sso-notice sso-top">
                  <p>
                    The default profile is missing, disabled or has a newer revision. New links
                    cannot use this default. Choose an enabled profile or select Standard rules (no profile),
                    then save.
                  </p>
                  {pinned?.enabled && (
                    <Button
                      variant="secondary"
                      isDisabled={busy || loading}
                      onClick={() =>
                        setSettings(
                          (current) =>
                            current && {
                              ...current,
                              defaultProfileRevision: pinned.revision,
                            },
                        )
                      }
                    >
                      Choose latest revision
                    </Button>
                  )}
                </div>
              )}
              <Button
                className="sso-top"
                onClick={() => void saveDefaults()}
                isDisabled={busy || loading || invalidDefault}
              >
                Save setup defaults
              </Button>
            </CardBody>
          </Card>
          <Card className="sso-top-lg">
            <CardBody>
              <div className="sso-section-heading">
                <Title headingLevel="h3" size="lg">Approved custom fields</Title>
                <ContextHelp label="approved custom fields">Choose existing Keycloak user fields customers may add to new setup links. Profiles supply default and required mappings. Each invitation saves its approved list. Create fields in Keycloak’s realm settings under User profile; this extension does not create them.</ContextHelp>
              </div>
              {approvedFields.length > 0 && <ul>{approvedFields.map(field => <li key={field} className="sso-section-heading">
                <code>{field}</code>
                {!settings.availableMappingFields?.includes(field) && <span className="sso-field-error">Not defined in Keycloak</span>}
                <Button variant="link" isDisabled={busy || loading} aria-label={`Remove ${field} approval`} onClick={() => { setApprovedFields(approvedFields.filter(value => value !== field)); setStatus(undefined); }}>Remove</Button>
              </li>)}</ul>}
              {!settings.availableMappingFields?.length && <p>Create custom fields in Keycloak’s realm settings under User profile, then reload this page.</p>}
              <div className="sso-field sso-top">
                <label htmlFor="approved-custom-field">Existing custom user field</label>
                <select id="approved-custom-field" className="sso-input" value={pendingField} disabled={busy || loading || approvedFields.length >= 32} onChange={event => setPendingField(event.target.value)}>
                  <option value="">Choose a field</option>
                  {(settings.availableMappingFields ?? []).filter(field => !approvedFields.includes(field)).map(field => <option key={field} value={field}>{field}</option>)}
                </select>
              </div>
              <div className="sso-actions sso-top">
                <Button variant="secondary" isDisabled={busy || loading || !pendingField || approvedFields.length >= 32} onClick={() => { setApprovedFields([...approvedFields, pendingField]); setPendingField(""); setStatus(undefined); }}>Approve field</Button>
                <Button isDisabled={busy || loading} onClick={() => void saveMappingFields()}>Save approved fields</Button>
              </div>
            </CardBody>
          </Card>
          <details
            className="sso-advanced-settings"
            open={advancedOpen}
            onToggle={(event) => setAdvancedOpen(event.currentTarget.open)}
          >
            <summary>
              Optional realm settings{" "}
              <span className="sso-advanced-description">
                After-setup links and shared notifications
              </span>
            </summary>
            <Card className="sso-top">
              <CardBody>
                <div className="sso-section-heading">
                  <Title headingLevel="h3" size="lg">
                    After-setup links
                  </Title>
                  <ContextHelp label="after-setup links">
                    Support opens help; Return opens the customer’s application. Both appear after successful activation. Blank fields inherit instance defaults.
                  </ContextHelp>
                </div>
                {(["supportUrl", "returnUrl"] as const).map(field => {
                  const support = field === "supportUrl";
                  const id = support ? "realm-support-url" : "realm-return-url";
                  const label = support ? "Support URL" : "Return URL";
                  const inherited = support ? settings.inheritedSupportUrl : settings.inheritedReturnUrl;
                  return <div className="sso-field sso-top" key={field}>
                    <div className="sso-profile-field-label"><label htmlFor={id}>{label}</label><ContextHelp label={label.toLowerCase()}>{support ? "Opens help" : "Returns to the customer’s application"} after successful activation. Leave blank to inherit the instance default.</ContextHelp></div>
                    <input type="url" className="sso-input" {...defaultsValidation.props(id, `${id}-hint`)} placeholder={inherited ?? "Optional HTTPS URL"} value={settings[field] ?? ""} disabled={busy || loading} onChange={event => { setSettings({ ...settings, [field]: event.target.value }); setStatus(undefined); }} />
                    <p id={`${id}-hint`} className="sso-field-hint">{inherited ? `Blank inherits instance default: ${inherited}` : "Blank inherits the instance default when configured."}</p>
                    <OwnerFieldError id={id} errors={defaultsValidation.errors} />
                  </div>;
                })}
                <Button
                  className="sso-top"
                  onClick={() => void saveDefaults()}
                  isDisabled={busy || loading || invalidDefault}
                >
                  Save after-setup links
                </Button>
              </CardBody>
            </Card>
            <Card className="sso-top-lg">
              <CardBody>
                <div className="sso-section-heading">
                  <Title headingLevel="h3" size="lg">
                    Shared realm notification
                  </Title>
                  <ContextHelp label="backend notification signing">
                    Notify your application when a connection changes. One endpoint receives
                    lifecycle events across this realm. Failed deliveries are retried, so the same
                    event may arrive more than once. Your server should remember event IDs and
                    ignore repeats. A shared signing key lets it check that messages came from this
                    extension.
                  </ContextHelp>
                </div>
                <p>One optional endpoint receives connection lifecycle events for this realm.</p>
                <p>
                  {configuration.notification.configured
                    ? "One realm notification is configured. Its signing secret cannot be retrieved."
                    : "No realm notification is configured."}
                </p>
                {!configuration.notification.available && (
                  <p className="sso-notice">
                    Notification service is unavailable. Ask the deployment operator to configure
                    the encryption key and approved origins. You can still disable an existing
                    notification.
                  </p>
                )}
                <p>
                  Approved notification origins:{" "}
                  {deployment.approvedNotificationOrigins.join(", ") || "None configured"}.
                </p>
                <OwnerErrorSummary validation={notificationValidation} />
                <label className="sso-field sso-top">
                  Backend notification URL
                  <input
                    {...notificationValidation.props("notification-url", "notification-url-hint")}
                    className="sso-input"
                    placeholder="https://app.example.com/api/sso/events"
                    value={url}
                    disabled={busy || loading || stale || !configuration.notification.available}
                    onChange={(event) => setUrl(event.target.value)}
                  />
                </label>
                <p id="notification-url-hint" className="sso-field-hint">
                  Use an approved origin and endpoint path, without credentials, query parameters or
                  fragments. HTTP is available only for approved development origins.
                </p>
                <OwnerFieldError id="notification-url" errors={notificationValidation.errors} />
                <div className="sso-actions sso-top">
                  <Button
                    onClick={() => void saveNotification()}
                    isDisabled={busy || loading || stale || !configuration.notification.available}
                  >
                    {configuration.notification.configured
                      ? "Replace notification"
                      : "Configure notification"}
                  </Button>
                  {configuration.notification.configured && (
                    <Button
                      variant="secondary"
                      onClick={() => void saveNotification(true)}
                      isDisabled={busy || loading || stale}
                    >
                      Disable notification
                    </Button>
                  )}
                </div>
                <p className="sso-field-hint sso-top">
                  Replacing the destination affects future events. Already queued events keep their
                  original destination.
                </p>
              </CardBody>
            </Card>
          </details>
          <details className="sso-advanced-settings">
            <summary>
              Deployment information{" "}
              <span className="sso-advanced-description">Read-only server configuration</span>
            </summary>
            <Card className="sso-top">
              <CardBody>
                <Title headingLevel="h3" size="lg">
                  Deployment summary
                </Title>
                <p>
                  Read-only, server-wide configuration managed by your deployment operator. These
                  values are not settings for individual links.
                </p>
                <dl className="sso-deployment-summary">
                  <dt>Realm</dt>
                  <dd>{configuration.realmName}</dd>
                  <dt>Versions</dt>
                  <dd>
                    Keycloak {configuration.keycloakVersion} · Plugin {configuration.pluginVersion}
                  </dd>
                  <dt>Setup base URL</dt>
                  <dd>{configuration.setupBaseUrl}</dd>
                  <dt>Mode</dt>
                  <dd>
                    {deployment.developmentMode ? "Development" : "Production"} · Public HTTPS:{" "}
                    {deployment.publicHttps ? "Yes" : "No"} · Organizations:{" "}
                    {deployment.organizationsEnabled ? "Enabled" : "Disabled"}
                  </dd>
                </dl>
                <p>
                  Shared rate key:{" "}
                  {deployment.sharedRateKeyConfigured ? "Configured" : "Not configured"}.
                </p>
                <p>
                  Notification encryption key:{" "}
                  {deployment.webhookEncryptionKeyConfigured ? "Configured" : "Not configured"}.
                </p>
                <p>
                  Key values, database credentials and native identity-provider secrets are never
                  returned here.
                </p>
                <Title headingLevel="h4" size="md" className="sso-top">
                  Request limits per minute
                </Title>
                <p>
                  Exchange: {deployment.rates.exchangePerMinute} · Setup session:{" "}
                  {deployment.rates.sessionPerMinute}
                </p>
                <Title headingLevel="h4" size="md" className="sso-top">
                  Notification delivery and retention
                </Title>
                <p>
                  Enabled realm notification limit: {deployment.outbox.enabledTargetLimit}. Retained
                  realm destinations: {deployment.outbox.totalTargetLimit}. History:{" "}
                  {deployment.outbox.historyDays} days. Delivery expiry:{" "}
                  {deployment.outbox.expiryDays} days.
                </p>
                <p>
                  Workers: {deployment.outbox.workers} · Attempts per run:{" "}
                  {deployment.outbox.maxAttemptsPerRun} · Run budget:{" "}
                  {deployment.outbox.runBudgetSeconds} seconds · Dispatch interval:{" "}
                  {deployment.outbox.dispatchIntervalSeconds} seconds · Cleanup batch:{" "}
                  {deployment.outbox.cleanupBatch} every {deployment.outbox.cleanupIntervalSeconds}{" "}
                  seconds.
                </p>
              </CardBody>
            </Card>
          </details>
        </>
      )}
      {secret && (
        <Modal
          variant={ModalVariant.small}
          title="Save this signing secret now"
          isOpen
          onClose={() => setSecret(undefined)}
          actions={[
            <Button key="dismiss" onClick={() => setSecret(undefined)}>
              I have saved the signing secret
            </Button>,
          ]}
        >
          <p>
            This key lets your server verify that notifications came from this extension. Copy it to
            your server now; it will not be shown again.
          </p>
          <code className="sso-revealed-secret">{secret}</code>
        </Modal>
      )}
    </section>
  );
}
