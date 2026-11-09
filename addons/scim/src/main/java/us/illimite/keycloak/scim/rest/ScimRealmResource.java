package us.illimite.keycloak.scim.rest;
import java.io.*;
import java.nio.charset.StandardCharsets;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.urls.UrlType;
import org.keycloak.headers.SecurityHeadersProvider;
import org.keycloak.util.JsonSerialization;
import org.keycloak.services.util.ResolveRelative;
import us.illimite.keycloak.scim.provisioning.scim.OrgScimResource;
/** Public static owner shell plus independently authenticated scoped SCIM resources. */
public final class ScimRealmResource {
 private static final String ROOT="scim-provisioning-admin-ui";
 private static final String REDIRECT_REGISTRATION="scim.provisioning.admin.redirects";
 private final KeycloakSession session;
 public ScimRealmResource(KeycloakSession session){this.session=session;}
 @Path("connections/{connectionId}/scim/v2") public OrgScimResource scim(@PathParam("connectionId")String connection){return new OrgScimResource(session,connection);}
 @GET @Path("admin") @Produces(MediaType.TEXT_HTML) public Response admin()throws IOException{
  var realm=session.getContext().getRealm();var frontend=session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
  var client=realm.getClientByClientId("security-admin-console");
  if(client!=null){
   String path;
   try{path=redirectPath(frontend,ResolveRelative.resolveRootUrl(session,client.getRootUrl()),realm.getName());}
   catch(IllegalArgumentException unsupported){return ScimAdminResource.secure(Response.status(Response.Status.CONFLICT).type(MediaType.TEXT_PLAIN_TYPE).entity("The native security-admin-console root URL must match the served SCIM administration path and must not end in a slash. Review that client's root URL in the native console.").build());}
   var required = java.util.List.of(path, path + "/*");
   var registered = client.getRedirectUris();
   if ("v1".equals(client.getAttribute(REDIRECT_REGISTRATION))) {
    if (!registered.containsAll(required)) {
     return ScimAdminResource.secure(Response.status(Response.Status.CONFLICT).type(MediaType.TEXT_PLAIN_TYPE)
             .entity("SCIM administration redirects were removed from the native security-admin-console client. Restore them in the Keycloak console to sign in.").build());
    }
   } else {
    required.stream().filter(redirect -> !registered.contains(redirect)).forEach(client::addRedirectUri);
    client.setAttribute(REDIRECT_REGISTRATION, "v1");
   }
  }
  String nonce=SecretGenerator.getInstance().generateBase64SecureId(16).replace("=","");
  try(var input=SpaResources.classpath(ROOT+"/index.html")){
   if(input==null)return ScimAdminResource.secure(Response.status(404).build());
   String html=new String(input.readAllBytes(),StandardCharsets.UTF_8);
   String base=KeycloakUriBuilder.fromUri(frontend).path("realms/{realm}/scim-provisioning/").build(realm.getName()).toString();
   String config=scriptSafe(JsonSerialization.writeValueAsString(new Bootstrap(frontend.toString().replaceFirst("/+$",""),realm.getName(),"security-admin-console",Config.getAdminRealm().equals(realm.getName()))));
   String head="<base href=\""+base.replace("\"","%22")+"\"><script nonce=\""+nonce+"\">window.__SCIM_ADMIN_CONFIG__="+config+";</script>";
   html=html.replace("<head>","<head>"+head);
   var headers=session.getProvider(SecurityHeadersProvider.class);if(headers!=null)headers.options().skipHeaders();
   return secureHtml(Response.ok(html,MediaType.TEXT_HTML_TYPE).build(),nonce,realm.getBrowserSecurityHeaders());
  }
 }
 @GET @Path("assets/{path: .+}") public Response asset(@PathParam("path")String path)throws IOException{return SpaResources.serveAsset(ROOT,path);}
 static Response secureHtml(Response response,String nonce,java.util.Map<String,String> realmHeaders){
  var builder=Response.fromResponse(response).header("Content-Security-Policy","default-src 'none'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'").header("X-Frame-Options","DENY").header("Permissions-Policy","camera=(), microphone=(), geolocation=()");
  for(var header:new org.keycloak.models.BrowserSecurityHeaders[]{org.keycloak.models.BrowserSecurityHeaders.STRICT_TRANSPORT_SECURITY,org.keycloak.models.BrowserSecurityHeaders.X_ROBOTS_TAG,org.keycloak.models.BrowserSecurityHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY}){
   String value=realmHeaders.getOrDefault(header.getKey(),header.getDefaultValue());if(value!=null&&!value.isBlank())builder.header(header.getHeaderName(),value);
  }
  return ScimAdminResource.secure(builder.build());
 }
 static String redirectPath(java.net.URI frontend,String resolvedRoot,String realm){
  String served=KeycloakUriBuilder.fromUri(frontend.getRawPath()).path("realms/{realm}/scim-provisioning/admin").build(realm).toString();
  if(resolvedRoot==null||resolvedRoot.isEmpty())return served;
  var root=java.net.URI.create(resolvedRoot);
  if(root.getHost()==null||!("http".equalsIgnoreCase(root.getScheme())||"https".equalsIgnoreCase(root.getScheme()))||root.getRawQuery()!=null||root.getRawFragment()!=null||root.getRawUserInfo()!=null)throw new IllegalArgumentException("Unsupported native client root URL");
  String path=root.getRawPath();
  if(path==null||path.isEmpty())return served;
  // Native resolution concatenates the root and callback verbatim, without path normalization.
  if(path.endsWith("/")||!served.startsWith(path+"/"))throw new IllegalArgumentException("Native client root path does not match the served path");
  return served.substring(path.length());
 }
 static String scriptSafe(String json){return json.replace("<","\\u003C").replace(">","\\u003E").replace("&","\\u0026").replace("\u2028","\\u2028").replace("\u2029","\\u2029");}
 public record Bootstrap(String serverBaseUrl,String loginRealm,String clientId,boolean multiRealm){}
}
