import { fileURLToPath } from 'node:url';

export function scimStackOptions(metadata, env = process.env) {
 const { mode, database } = metadata;
 const rootOnly = mode === 'core' || database === 'mysql';
 const relativePath = rootOnly ? metadata.relativePath || '' : metadata.relativePath ?? env.IDP_BROWSER_RELATIVE_PATH ?? '';
 if (!['addon', 'both', 'core'].includes(mode) || !['postgres', 'mysql'].includes(database)
  || database === 'mysql' && mode !== 'addon' || rootOnly && relativePath !== '' || !['', '/auth'].includes(relativePath)) {
  throw new Error('Unsupported SCIM browser fixture matrix');
 }
 let prebuiltImage;
 if (mode === 'core') prebuiltImage = env.SCIM_BROWSER_CORE_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-core-org';
 else if (database === 'mysql') prebuiltImage = env.SCIM_BROWSER_MYSQL_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-addon-mysql';
 else if (relativePath === '/auth') prebuiltImage = mode === 'both' ? env.SCIM_BROWSER_BOTH_AUTH_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-both-auth' : env.SCIM_BROWSER_ADDON_AUTH_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-addon-auth';
 else prebuiltImage = mode === 'both' ? env.SCIM_BROWSER_BOTH_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-both' : env.SCIM_BROWSER_ADDON_IMAGE || 'keycloak-self-service-sso-wizard:sso-split-addon';
 return { prebuiltImage, database, relativePath, providerFilename: mode === 'addon' ? 'keycloak-scim-provisioning.jar' : 'keycloak-self-service-sso-wizard.jar',
  ...(mode === 'core' ? {} : { composeFiles: [fileURLToPath(new URL('./compose.yml', import.meta.url))] }) };
}
