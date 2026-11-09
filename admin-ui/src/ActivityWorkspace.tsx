import { Alert, Button, Label, Spinner, Title } from "@patternfly/react-core";
import { useEffect, useState } from "react";
import { safeAdminError, type WorkspaceApi } from "./api";
import { formatTimestamp } from "./format";
import { CopyIdentifier, OrganizationContext, RealmContext, WorkspaceScope } from "./WorkspaceScope";
import type { WorkspaceActivity, WorkspaceActivityDetail, WorkspacePage, WorkspaceQuery } from "./types";

const actions: Record<string, string> = {
  LINK_ISSUED: "Link created", LINK_EXCHANGED: "Link opened", LINK_REVOKED: "Link revoked", LINK_EXPIRED: "Link expired",
  DRAFT_CREATED: "Configuration saved", TEST_STARTED: "Sign-in test started", TEST_SUCCEEDED: "Sign-in test passed", TEST_FAILED: "Sign-in test failed",
  UNTESTED_ACKNOWLEDGED: "Untested setup acknowledged", ACTIVATED: "Connection activated", CREDENTIALS_ROTATED: "Credentials updated",
  MAINTENANCE_COMPLETED: "Connection updated", PROVISIONING_ENABLED: "Provisioning turned on",
  PROVISIONING_WITHDRAWN: "Provisioning offer withdrawn", CANCELLED: "Setup cancelled", CLEANED_UP: "Draft cleaned up", RECONCILED: "Connection reconciled", FAILED: "Setup failed",
};
export function ActivityWorkspace({ api, query = {}, compact = false, refreshKey = 0 }: { api: WorkspaceApi; query?: WorkspaceQuery; compact?: boolean; refreshKey?: number }) {
  const context = JSON.stringify(query);
  const [position, setPosition] = useState({ api, context, first: 0 });
  const first = position.api === api && position.context === context ? position.first : 0;
  const setFirst = (value: number) => setPosition({ api, context, first: value });
  const [selected, setSelected] = useState<string>();
  const condensed = compact || !!selected;
  const [result, setResult] = useState<{ api: WorkspaceApi; context: string; first: number; page?: WorkspacePage<WorkspaceActivity>; error?: string }>();
  const current = result?.api === api && result.context === context && result.first === first ? result : undefined;
  useEffect(() => { setSelected(undefined); }, [api, context]);
  useEffect(() => {
    let active = true;
    void api.activity({ ...JSON.parse(context), first, max: 20 }).then(page => {
      if (active) {
        setResult({ api, context, first, page });
        setSelected(id => page.items.some(event => event.id === id) ? id : undefined);
      }
    }).catch(reason => { if (active) setResult({ api, context, first, error: safeAdminError(reason, "Could not load setup activity.") }); });
    return () => { active = false; };
  }, [api, context, first, refreshKey]);
  return <div className={selected && !compact ? "sso-focused-grid sso-focused-split" : "sso-focused-grid"}>
    <section aria-label="Activity list">
      {!current && <Spinner aria-label="Loading activity" size="lg" />}
      {current?.error && <Alert variant="danger" isInline title={current.error} />}
      {current?.page && <>
        <div className="sso-table-wrap"><table className="pf-v5-c-table pf-m-compact sso-focused-table" role="grid" aria-label="Setup activity">
          <thead><tr><th>What happened</th>{!condensed && <th>Connection / scope</th>}<th>Result</th>{!condensed && <th>When</th>}<th className="sso-table-action" /></tr></thead>
          <tbody>{current.page.items.map(event => <tr key={event.id} className={selected === event.id ? "sso-focused-selected" : ""}>
            <td><strong>{actions[event.eventType] || "Setup action"}</strong>
              {condensed && !compact && <><small>Connection alias: {event.connectionAlias || "Pending connection"}</small><RealmContext realm={event.realm} /><small>Organization: {event.organization?.name || event.organization?.alias || (event.organization ? "Deleted organization" : "Realm Connection (no orgs)")}</small></>}
              {condensed && <small><time dateTime={new Date(event.createdAt * 1000).toISOString()}>{formatTimestamp(event.createdAt)}</time></small>}
            </td>
            {!condensed && <td><strong>{event.connectionAlias || "Pending connection"}</strong><small>Connection alias</small><RealmContext realm={event.realm} /><small>Organization: {event.organization?.name || event.organization?.alias || (event.organization ? "Deleted organization" : "Realm Connection (no orgs)")}</small></td>}
            <td><Label color={event.outcome === "SUCCESS" ? "green" : event.outcome === "FAILED" ? "red" : "orange"}>{event.outcome === "SUCCESS" ? "Succeeded" : event.outcome === "FAILED" ? "Failed" : "Denied"}</Label></td>
            {!condensed && <td><time className="sso-activity-time" dateTime={new Date(event.createdAt * 1000).toISOString()}>{new Date(event.createdAt * 1000).toLocaleDateString()}<small>{new Date(event.createdAt * 1000).toLocaleTimeString()}</small></time></td>}<td className="sso-table-action"><Button variant="link" isInline aria-label="View event" onClick={() => setSelected(event.id)}>View</Button></td>
          </tr>)}</tbody>
        </table></div>
        {!current.page.items.length && <p className="sso-focused-empty">No matching setup activity.</p>}
        <div className="sso-focused-pagination"><span>{current.page.total} events</span><div>
          <Button variant="secondary" aria-label="Previous activity page" isDisabled={first === 0} onClick={() => { setSelected(undefined); setFirst(Math.max(0, first - 20)); }}>Previous</Button>{" "}
          <Button variant="secondary" aria-label="Next activity page" isDisabled={first + 20 >= current.page.total} onClick={() => { setSelected(undefined); setFirst(first + 20); }}>Next</Button>
        </div></div>
      </>}
    </section>
    {selected && <ActivityDetails key={`${context}-${selected}-${refreshKey}`} api={api} id={selected} onClose={() => setSelected(undefined)} />}
  </div>;
}
function ActivityDetails({ api, id, onClose }: { api: WorkspaceApi; id: string; onClose: () => void }) {
  const [result, setResult] = useState<{ api: WorkspaceApi; id: string; detail?: WorkspaceActivityDetail; error?: string }>();
  const current = result?.api === api && result.id === id ? result : undefined;
  useEffect(() => {
    let active = true;
    api.activityDetail(id).then(detail => { if (active) setResult({ api, id, detail }); })
      .catch(reason => { if (active) setResult({ api, id, error: safeAdminError(reason, "Could not load activity details.") }); });
    return () => { active = false; };
  }, [api, id]);
  const event = current?.detail?.event;
  return <aside aria-label="Activity details" className="sso-focused-detail">
    <div className="sso-focused-detail-heading"><Title headingLevel="h2" size="lg">Activity details</Title><Button variant="plain" aria-label="Close event details" onClick={onClose}>×</Button></div>
    {!current && <Spinner aria-label="Loading event" size="md" />}
    {current?.error && <Alert variant="danger" isInline title={current.error} />}
    {event && current?.detail && <>
      <h3>{actions[event.eventType] || "Setup action"}</h3><p>{formatTimestamp(event.createdAt)}</p>
      <p>Connection alias: <span>{event.connectionAlias || "Pending connection"}</span></p>
      <WorkspaceScope realm={event.realm} organizations={event.organization ? [event.organization] : []} organizationLabel="Event organization" />
      <dl className="sso-workspace-scope"><dt>Connection organizations</dt><dd>{event.linkOrganizations === null ? "Scope unavailable" : event.linkOrganizations.length ? event.linkOrganizations.map(org => <div key={org.id}><OrganizationContext organization={org} showId={false} /><span className="sso-context-label">Organization ID</span><CopyIdentifier label="connection organization ID" value={org.id} /></div>) : "Realm Connection (no orgs)"}
        </dd><dt>Result</dt><dd>{event.outcome === "SUCCESS" ? "Succeeded" : event.outcome === "FAILED" ? "Failed" : "Denied"}</dd>
        {event.errorCategory && <><dt>Error category</dt><dd>{/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(event.errorCategory) ? event.errorCategory : "Setup action failed"}</dd></>}
        <dt>Event ID</dt><dd><CopyIdentifier label="event ID" value={event.id} /></dd>
        {event.setupLinkId && <><dt>Link ID</dt><dd><CopyIdentifier label="link ID" value={event.setupLinkId} /></dd></>}
        {event.connectionId && <><dt>Connection ID</dt><dd><CopyIdentifier label="connection ID" value={event.connectionId} /></dd></>}
        {event.actorId && <><dt>Actor ID</dt><dd><CopyIdentifier label="actor ID" value={event.actorId} /></dd></>}
      </dl>
      <details className="sso-focused-delivery"><summary>Notification delivery</summary>
        {!current.detail.deliveryCorrelationAvailable ? <p>No notification record is linked to this event.</p> : !current.detail.deliveries.length ? <p>No notification deliveries for this event.</p> : current.detail.deliveries.map(delivery => <dl key={delivery.id} className="sso-workspace-scope">
          <dt>Destination</dt><dd>{delivery.destinationUrl ? <code>{delivery.destinationUrl}</code> : "Destination unavailable"}<CopyIdentifier label="notification destination ID" value={delivery.webhookId} /></dd>
          <dt>State</dt><dd>{delivery.state}</dd><dt>Attempts</dt><dd>{delivery.attempts}</dd>
          <dt>HTTP status</dt><dd>{delivery.lastHttpStatus ?? "Not available"}</dd>
          <dt>Completed</dt><dd>{delivery.completedAt ? formatTimestamp(delivery.completedAt) : "Pending"}</dd>
          <dt>Delivery ID</dt><dd><CopyIdentifier label="delivery ID" value={delivery.id} /></dd>
        </dl>)}
      </details>
    </>}
  </aside>;
}
