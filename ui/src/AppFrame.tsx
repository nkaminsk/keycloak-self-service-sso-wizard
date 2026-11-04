import type { ReactNode } from "react";
import type { CSSProperties } from "react";
import { BrandMark, EXTENSION_NAME } from "../../shared-ui/BrandMark";

function brandingAsset(apiBase: string, id?: string | null): string | undefined {
  if (!id || !/^[A-Za-z0-9_-]{1,100}$/.test(id)) return undefined;
  const url = new URL(`${apiBase}/brand-assets/${encodeURIComponent(id)}`, window.location.href);
  return url.origin === window.location.origin ? url.pathname : undefined;
}

function contrastingTextColor(color: string): string {
  const rgb = Number.parseInt(color.slice(1), 16);
  const linear = (value: number) => value / 255 <= 0.04045 ? value / 255 / 12.92 : ((value / 255 + 0.055) / 1.055) ** 2.4;
  const luminance = 0.2126 * linear((rgb >> 16) & 255) + 0.7152 * linear((rgb >> 8) & 255) + 0.0722 * linear(rgb & 255);
  return (luminance + 0.05) / 0.05 >= 1.05 / (luminance + 0.05) ? "#000000" : "#FFFFFF";
}

export function AppFrame({
  children,
  organization,
  branding,
  apiBase,
}: {
  children: ReactNode;
  organization?: string;
  branding?: { name: string; logoAssetId?: string | null; accent?: string; headerColor?: string | null };
  apiBase?: string;
}) {
  const logo = apiBase ? brandingAsset(apiBase, branding?.logoAssetId) : undefined;
  const style = {
    ...(branding?.accent && /^#[0-9a-fA-F]{6}$/.test(branding.accent)
      ? { "--sso-accent": branding.accent, "--sso-primary-text": contrastingTextColor(branding.accent) } : {}),
    ...(branding?.headerColor && /^#[0-9a-fA-F]{6}$/.test(branding.headerColor)
      ? { "--sso-header-background": branding.headerColor, "--sso-header-text": contrastingTextColor(branding.headerColor) } : {}),
  } as CSSProperties;
  return (
    <div className="sso-app" style={style}>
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
        <div className="sso-brand" aria-label={branding?.name ?? EXTENSION_NAME}>
          {logo ? <img className="sso-brand-image" src={logo} alt="" /> : <BrandMark />}
          <div>
            <span className="sso-brand-name">{branding?.name ?? EXTENSION_NAME}</span>
            <span className="sso-brand-caption">Connection setup</span>
          </div>
        </div>
        <div className="sso-header-context">
          Single sign-on<strong>{organization ?? "Secure connection setup"}</strong>
        </div>
      </header>
      <main id="main-content" className="sso-main" tabIndex={-1}>
        {children}
      </main>
      <footer className="sso-footer">
        Powered by <strong>{EXTENSION_NAME}</strong>
      </footer>
    </div>
  );
}
