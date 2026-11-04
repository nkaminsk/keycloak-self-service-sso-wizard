import { Alert, Card, CardBody, Spinner, Title } from "@patternfly/react-core";
import type Keycloak from "keycloak-js";
import { useEffect, useMemo, useState } from "react";
import { AdminApi, WorkspaceApi } from "./api";
import { resolveEnvironment, type AdminEnvironment } from "./config";
import { initKeycloak } from "./keycloak";
import { LinksView } from "./LinksView";
import { FocusedWorkspace } from "./FocusedWorkspace";
import { AppFrame } from "./AppFrame";

export const App = () => {
  const env = useMemo<AdminEnvironment>(() => resolveEnvironment(), []);
  const [keycloak, setKeycloak] = useState<Keycloak>();
  const [authError, setAuthError] = useState<string>();
  useEffect(() => {
    let active = true;
    initKeycloak(env).then(kc => { if (active) setKeycloak(kc); })
      .catch(() => { if (active) setAuthError("Could not sign in. Please reload the page."); });
    return () => { active = false; };
  }, [env]);
  const principal = keycloak?.subject;
  const session = keycloak?.tokenParsed?.sid;
  if (authError) return <AppFrame><div className="sso-state"><Card className="sso-state-card"><CardBody>
    <Title headingLevel="h1" className="pf-v5-u-mb-lg">Administration unavailable</Title><Alert variant="danger" isInline title={authError} />
  </CardBody></Card></div></AppFrame>;
  if (!keycloak) return <AppFrame><div className="sso-state" role="status"><div className="sso-loading"><Spinner size="lg" aria-label="Signing in" /><p>Signing you in securely…</p></div></div></AppFrame>;
  return <AuthenticatedWorkspace key={`${principal}-${session}`} env={env} keycloak={keycloak} />;
};
function AuthenticatedWorkspace({ env, keycloak }: { env: AdminEnvironment; keycloak: Keycloak }) {
  const [fallback, setFallback] = useState(false);
  const api = useMemo(() => new WorkspaceApi(env.serverBaseUrl, env.loginRealm, keycloak), [env.serverBaseUrl, env.loginRealm, keycloak]);
  const realmApi = useMemo(() => new AdminApi(env.serverBaseUrl, env.loginRealm, keycloak), [env.serverBaseUrl, env.loginRealm, keycloak]);
  const [access, setAccess] = useState<{ api: AdminApi; platformOwner: boolean }>();
  useEffect(() => {
    if (env.multiRealm) return;
    let active = true;
    realmApi.getAccess().then(value => { if (active) setAccess({ api: realmApi, platformOwner: value.platformOwner }); })
      .catch(() => { if (active) setAccess({ api: realmApi, platformOwner: false }); });
    return () => { active = false; };
  }, [realmApi, env.multiRealm]);
  if (!env.multiRealm && access?.api !== realmApi) return <AppFrame realm={env.loginRealm}><div className="sso-state" role="status"><Spinner size="lg" aria-label="Checking administration access" /></div></AppFrame>;
  const delegated = !env.multiRealm && access?.api === realmApi && !access.platformOwner;
  return <AppFrame realm={fallback || delegated ? env.loginRealm : undefined}>
    {fallback || delegated ? <LinksView api={realmApi} serverBaseUrl={env.serverBaseUrl} realm={env.loginRealm} initialSection="links" initialStatus="OPEN" /> :
      <FocusedWorkspace api={api} serverBaseUrl={env.serverBaseUrl} keycloak={keycloak} onDenied={() => setFallback(true)} />}
  </AppFrame>;
}
