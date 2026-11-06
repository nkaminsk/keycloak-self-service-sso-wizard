import { Alert } from "@patternfly/react-core";
import type { ProbeDetails } from "./api";

const failed = (details?: ProbeDetails) => Boolean(details && (
  ["DIFFERENT_USER", "TRANSIENT_FORMAT", "TRANSIENT_CONFIRMED"].includes(details.verdict ?? "") ||
  ["invalid_identifier", "required_claims_missing", "first_login_reauthentication_required", "second_login_reauthentication_required"].includes(details.messageCode ?? "")
));

export function TestDetails({ details, now, noResponse = false }: { details?: ProbeDetails; now: number; noResponse?: boolean }) {
  const expired = details && (!Number.isFinite(details.recordedAt) || now - details.recordedAt >= 900);
  return <details className="sso-test-details" open={failed(details) || noResponse}>
    <summary>Test details</summary>
    {noResponse ? <p>No verified response was received for this attempt. There are no returned claims to show.</p>
      : !details ? <p>No details were retained for this test. Run it again to collect them.</p>
        : expired ? <p>Test details expired. Run the test again to inspect a fresh response.</p>
          : <>
            <dl><dt>User ID</dt><dd><code>{details.userId == null ? "Not returned" : JSON.stringify(details.userId)}</code></dd>
              <dt>Identity source</dt><dd>{details.identitySource}</dd></dl>
            {details.truncated && <Alert variant="warning" isInline title="Response preview truncated">Some fields or values could not be fully displayed.</Alert>}
            {details.sources.map((source, sourceIndex) => <table key={sourceIndex}>
              <caption>{source.label}</caption>
              <thead><tr><th scope="col">Claim</th><th scope="col">Returned value</th></tr></thead>
              <tbody>{source.claims.map((claim, claimIndex) => <tr key={claimIndex}>
                <th scope="row"><code>{claim.name}</code>{claim.friendlyName && <span className="sso-claim-friendly-name">{claim.friendlyName}</span>}</th>
                <td><pre>{claim.valueJson}</pre></td>
              </tr>)}</tbody>
            </table>)}
          </>}
  </details>;
}
