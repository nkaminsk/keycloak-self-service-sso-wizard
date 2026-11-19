import { Alert, Button, Title } from "@patternfly/react-core";
import { useEffect, useRef, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import { ContextHelp } from "./ContextHelp";
import { OwnerErrorSummary, OwnerFieldError } from "./OwnerFormErrors";
import { completionUrlError, useOwnerValidation } from "./ownerValidation";
import { CatalogueControls } from "../../shared-ui/CataloguePage";
import { useOwnerProfilePage } from "./ownerProfilePage";
import type { ProfileSettings } from "./types";

const scopes = new WeakMap<AdminApi, number>();
let nextScope = 0;
export function InstanceProfileSettings({ api }: { api: AdminApi }) {
  if (!scopes.has(api)) scopes.set(api, ++nextScope);
  return <SettingsForm key={scopes.get(api)} api={api} />;
}
function SettingsForm({ api }: { api: AdminApi }) {
  const [settings, setSettings] = useState<ProfileSettings>();
  const directory = useOwnerProfilePage(api, settings?.defaultProfileId);
  const profiles = directory.options;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [status, setStatus] = useState<string>();
  const lifetime = useRef(0);
  const validation = useOwnerValidation({
    "instance-support-url": settings?.supportUrl ? completionUrlError(settings.supportUrl) : undefined,
    "instance-return-url": settings?.returnUrl ? completionUrlError(settings.returnUrl) : undefined,
  });
  useEffect(() => {
    const version = ++lifetime.current;
    api.getProfileSettings()
      .then(value => {
        if (version !== lifetime.current) return;
        setSettings(value);
      }).catch(reason => {
        if (version === lifetime.current) setError(safeAdminError(reason, "Could not load instance settings."));
      });
    const activeLifetime = lifetime;
    return () => { activeLifetime.current++; };
  }, [api]);
  const selected = directory.pinned;
  const unavailable = !!settings?.defaultProfileId && !selected?.enabled;
  const save = async () => {
    if (!settings || unavailable || busy || !validation.validate()) return;
    const version = lifetime.current;
    setBusy(true); setError(undefined); setStatus(undefined);
    const next: ProfileSettings = {
      completionOrigins: settings.completionOrigins,
      supportUrl: settings.supportUrl?.trim() || null,
      returnUrl: settings.returnUrl?.trim() || null,
      defaultProfileId: settings.defaultProfileId,
      defaultProfileRevision: settings.defaultProfileId ? selected?.revision ?? null : null,
    };
    try {
      await api.saveProfileSettings(next);
      if (version !== lifetime.current) return;
      setSettings(next); setStatus("Instance settings saved. New invitations use these defaults.");
    } catch (reason) {
      if (version === lifetime.current) setError(safeAdminError(reason, "Could not save instance settings."));
    } finally {
      if (version === lifetime.current) setBusy(false);
    }
  };
  return <section className="sso-workspace sso-instance-settings" aria-label="Instance settings">
    <Title headingLevel="h2" size="xl">Instance settings</Title>
    <p className="sso-top sso-bottom">Reusable defaults for realms.</p>
    {error && <Alert variant="danger" isInline title={error} className="sso-bottom" />}
    {status && <p role="status" className="sso-bottom">{status}</p>}
    {!settings && !error && <p role="status">Loading instance settings…</p>}
    {settings && <>
      <OwnerErrorSummary validation={validation} />
      <div className="sso-field">
        <div className="sso-profile-field-label"><label htmlFor="instance-default-profile">Instance default profile</label><ContextHelp label="instance default profile">Used when a link has no selected profile and its realm has no default. New links use the latest enabled revision; existing links keep their saved rules.</ContextHelp></div>
        <select id="instance-default-profile" className="sso-input" value={settings.defaultProfileId ?? ""} disabled={busy} onChange={event => {
          const profile = profiles.find(item => item.id === event.target.value);
          setSettings({ ...settings, defaultProfileId: profile?.id ?? null, defaultProfileRevision: profile?.revision ?? null });
          setStatus(undefined);
        }}>
          <option value="">Standard rules (no profile)</option>
          {unavailable && <option value={settings.defaultProfileId!}>Unavailable default profile</option>}
          {profiles.filter(profile => profile.enabled).map(profile => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
        </select>
      </div>
      <CatalogueControls label="default profiles" page={directory.page} rows={directory.rows} disabled={busy} />
      {directory.error && <Alert variant="danger" isInline title={directory.error} />}
      {unavailable && <Alert variant="warning" isInline title="Instance default needs attention" className="sso-top">Choose an enabled instance profile or standard rules. New invitations cannot use the unavailable default.</Alert>}
      <details className="sso-instance-websites sso-top-lg" {...(Object.values(validation.errors).some(Boolean) ? { open: true } : {})}>
        <summary>After-setup links</summary>
        <p className="sso-field-hint sso-top">Optional links reused across realms.</p>
        {(["supportUrl", "returnUrl"] as const).map(field => {
          const support = field === "supportUrl";
          const id = support ? "instance-support-url" : "instance-return-url";
          const label = support ? "Support URL" : "Return URL";
          return <div className="sso-field sso-top" key={field}>
            <div className="sso-profile-field-label"><label htmlFor={id}>{label}</label><ContextHelp label={label.toLowerCase()}>{support ? "Opens help" : "Returns to the customer’s application"} after successful activation. Save an instance default once to reuse it across realms.</ContextHelp></div>
            <input type="url" className="sso-input" placeholder={support ? "https://support.example.com/help" : "https://app.example.com/settings/sso"} {...validation.props(id)} value={settings[field] ?? ""} disabled={busy} onChange={event => { setSettings({ ...settings, [field]: event.target.value }); setStatus(undefined); }} />
            <OwnerFieldError id={id} errors={validation.errors} />
          </div>;
        })}
      </details>
      <Button variant="primary" className="sso-top-lg" isLoading={busy} isDisabled={busy || unavailable} onClick={() => void save()}>Save instance settings</Button>
    </>}
  </section>;
}
