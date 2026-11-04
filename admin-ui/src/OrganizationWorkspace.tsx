import { FormGroup } from "@patternfly/react-core";
import { useState } from "react";
import type { AdminApi } from "./api";
import { IntegrationsWorkspace } from "./IntegrationsWorkspace";
import { OrganizationSelect } from "./OrganizationPicker";
import type { OrganizationSummary } from "./types";

const EMPTY_ORGANIZATIONS: OrganizationSummary[] = [];
const ALL_HISTORY = "__all__";

export function OrganizationWorkspace({
  api,
  organizations = EMPTY_ORGANIZATIONS,
  organizationsEnabled = true,
}: {
  api: AdminApi;
  organizations?: OrganizationSummary[];
  organizationsEnabled?: boolean;
}) {
  const [selection, setSelection] = useState({ api, id: ALL_HISTORY });
  const selected = organizationsEnabled && selection.api === api ? selection.id : ALL_HISTORY;
  return (
    <section className="sso-workspace" aria-label="Notification history">
      <p>Recent events and notification deliveries across the current realm, newest first.{organizationsEnabled && " Filter by organization when needed."}</p>
      {organizationsEnabled && <FormGroup label="Organization filter (optional)" fieldId="notification-history-organization" className="sso-top">
        <OrganizationSelect
          api={api}
          organizations={organizations}
          label="Notification history organization"
          selectProps={{ id: "notification-history-organization" }}
          value={selected}
          fixedOptions={[{ value: ALL_HISTORY, label: "All organizations and realm" }]}
          onChange={(id) => setSelection({ api, id })}
        />
      </FormGroup>}
      <IntegrationsWorkspace key={selected} api={api} organizationId={selected === ALL_HISTORY ? undefined : selected} />
    </section>
  );
}
