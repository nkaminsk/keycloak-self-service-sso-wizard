// Intrinsic dimensions reserve the correct space as each screenshot loads.
export const guideImages = {
  "connection-type-choices": { full: [934, 430], detail: [348, 640] },
  "login-page-setting": { full: [487, 524], detail: [303, 34] },
  "maintenance-apply": { full: [1280, 900], detail: [430, 920] },
  "oidc-configuration": { full: [934, 774], detail: [348, 74] },
  "oidc-mappings": { full: [934, 1165], detail: [348, 215] },
  "oidc-registration": { full: [934, 200], detail: [348, 68] },
  "oidc-tests": { full: [934, 1435], detail: [311, 109] },
  "saml-configuration": { full: [934, 422], detail: [348, 74] },
  "saml-mappings": { full: [934, 1211], detail: [348, 66] },
  "saml-registration": { full: [934, 246], detail: [348, 295] },
  "saml-tests": { full: [934, 1547], detail: [311, 109] },
  "scim-complete": { full: [348, 85] },
  "scim-invitation": { full: [487, 384], detail: [303, 34] },
  "scim-offer": { full: [598, 127], detail: [348, 152] },
  "scim-owner": { full: [1280, 844], detail: [390, 161] },
  "setup-page-branding": { full: [1062, 769], detail: [356, 215] },
  "test-sign-in": { full: [1280, 900], detail: [366, 133] },
} as const;

export type GuideImageName = keyof typeof guideImages;
