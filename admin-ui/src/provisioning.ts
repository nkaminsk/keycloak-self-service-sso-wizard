/** Badge text for an active provisioning connection; an expired token is called out, never shown as upcoming. */
export function provisioningLabel(tokenExpiresAt: number | null | undefined, nowSeconds = Date.now() / 1000): string {
  if (!tokenExpiresAt) return "Provisioning on";
  const date = new Date(tokenExpiresAt * 1000).toLocaleDateString();
  return tokenExpiresAt <= nowSeconds
    ? `Provisioning on · token expired ${date}`
    : `Provisioning on · expires ${date}`;
}
