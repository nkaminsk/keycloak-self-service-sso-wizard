import { Checkbox } from "@patternfly/react-core";
import { SCOPE_OPERATIONS } from "./provisioningScopes";

/** Read, create, replace, update and delete, for users and for groups; users need at least one. */
export function ProvisioningScopesPicker({ scopes, onChange, error }: {
  scopes: string[];
  onChange: (scopes: string[]) => void;
  error?: string;
}) {
  const toggle = (scope: string, checked: boolean) =>
    onChange(checked ? [...new Set([...scopes, scope])].sort() : scopes.filter((item) => item !== scope));
  return (
    <fieldset className="sso-scope-picker" aria-describedby={error ? "provisioning-scopes-error" : undefined}>
      <legend>Token permissions</legend>
      {(["users", "groups"] as const).map((kind) => (
        <div key={kind} className="sso-scope-row" role="group" aria-label={kind === "users" ? "Users" : "Groups"}>
          <span className="sso-scope-kind" aria-hidden="true">{kind === "users" ? "Users" : "Groups"}</span>
          <div className="sso-scope-options">
            {SCOPE_OPERATIONS.map(({ verb, label }) => {
              const scope = `${verb}:${kind}`;
              return (
                <Checkbox key={scope} id={`scope-${verb}-${kind}`} label={label} aria-label={`${label} ${kind}`}
                  isChecked={scopes.includes(scope)} onChange={(_event, checked) => toggle(scope, checked)} />
              );
            })}
          </div>
        </div>
      ))}
      {error && <p id="provisioning-scopes-error" className="pf-v5-c-form__helper-text pf-m-error" role="alert">{error}</p>}
    </fieldset>
  );
}
