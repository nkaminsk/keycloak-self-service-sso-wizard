import type { ReactNode } from "react";
import { BrandMark, EXTENSION_NAME } from "../../shared-ui/BrandMark";

export function AppFrame({
  children,
  realm,
  guide = false,
}: {
  children: ReactNode;
  realm?: string;
  guide?: boolean;
}) {
  return (
    <div className="sso-app">
      <a
        className="sso-skip-link"
        href={`${window.location.pathname}${window.location.search}#main-content`}
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("main-content")?.focus();
        }}
      >
        Skip to content
      </a>
      <header className="sso-header">
        <div className="sso-brand" aria-label={EXTENSION_NAME}>
          <BrandMark />
          <div>
            <span className="sso-brand-name">{EXTENSION_NAME}</span>
            <span className="sso-brand-caption">Keycloak extension</span>
          </div>
        </div>
        <div className="sso-header-context sso-owner-header-context">
          <span>
            {guide ? "Learn the extension" : "Administration"}
            <strong>{guide ? "User guide" : realm ? `Realm: ${realm}` : "All realms"}</strong>
          </span>
          <a
            className="sso-header-link"
            href={guide ? window.location.pathname : `${window.location.pathname}?guide=1#start`}
            target={guide ? undefined : "_blank"}
            rel={guide ? undefined : "noopener"}
          >
            {guide ? "Back to extension" : "User guide"}
          </a>
        </div>
      </header>
      <main id="main-content" className="sso-main" tabIndex={-1}>
        {children}
      </main>
      <footer className="sso-footer">
        Powered by <strong>illimité</strong>
      </footer>
    </div>
  );
}
