package us.illimite.keycloak.scim.rest;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Map;
import jakarta.ws.rs.core.Response;
public class ScimBrowserHeadersTest {
 @org.junit.BeforeClass public static void runtime(){us.illimite.keycloak.scim.provisioning.scim.ScopedScimHttpContractTest.responseRuntime();}
 @org.junit.AfterClass public static void cleanup(){us.illimite.keycloak.scim.provisioning.scim.ScopedScimHttpContractTest.restoreRuntime();}
 @Test public void customNonceCspPreservesNativeRealmSecurityHeaders(){var response=ScimRealmResource.secureHtml(Response.ok("shell").build(),"nonce",Map.of("strictTransportSecurity","max-age=12345", "xRobotsTag","none", "contentSecurityPolicyReportOnly","default-src 'self'"));assertEquals("max-age=12345",response.getHeaderString("Strict-Transport-Security"));assertEquals("none",response.getHeaderString("X-Robots-Tag"));assertEquals("default-src 'self'",response.getHeaderString("Content-Security-Policy-Report-Only"));assertTrue(response.getHeaderString("Content-Security-Policy").contains("'nonce-nonce'"));assertEquals("camera=(), microphone=(), geolocation=()",response.getHeaderString("Permissions-Policy"));}
}
