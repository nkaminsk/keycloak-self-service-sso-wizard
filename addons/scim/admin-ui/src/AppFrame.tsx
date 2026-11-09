import type { ReactNode } from "react";

export function AppFrame({ children, realm }: { children: ReactNode; realm?: string }) {
  return (
    <div className="sso-app">
      <a className="sso-skip-link" href={`${window.location.pathname}${window.location.search}#main-content`} onClick={(event) => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>Skip to content</a>
      <header className="sso-header">
        <div className="sso-brand" aria-label="unified">
          <span className="sso-brand-mark" aria-hidden="true">u.</span>
          <div><span className="sso-brand-name">unified</span><span className="sso-brand-caption">SCIM provisioning</span></div>
        </div>
        <div className="sso-header-context">Administration<strong>{realm ? `Realm: ${realm}` : "Select a realm"}</strong></div>
      </header>
      <main id="main-content" className="sso-main" tabIndex={-1}>{children}</main>
      <footer className="sso-footer">Powered by <strong>illimité</strong></footer>
    </div>
  );
}
