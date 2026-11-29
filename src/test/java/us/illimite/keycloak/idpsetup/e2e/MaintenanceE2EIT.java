package us.illimite.keycloak.idpsetup.e2e;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Native HTTP integration: no synthetic broker success or callback bypass. */
public class MaintenanceE2EIT {
    static KeycloakContainer container; static Rest rest; static String admin,organization,profile;
    static final String ADMIN="/admin/realms/master", LINKS=ADMIN+"/idp-setup-links", PUBLIC="/realms/master/idp-setup";
    @BeforeClass public static void start() {
        assertTrue("Docker is required for -Pe2e. Install the Docker CLI and start a reachable daemon, "
                + "or omit -Pe2e to run unit tests only.", KeycloakContainer.isDockerAvailable());
        container=new KeycloakContainer();container.start();rest=new Rest(container.baseUrl());admin=rest.adminToken();
        status(204,rest.putJson(ADMIN,admin,Rest.json(Map.of("organizationsEnabled",true))));
        status(201,rest.postJson(ADMIN+"/organizations",admin,Rest.json(Map.of("name","Maintenance","alias","maintenance","enabled",true,"domains",List.of(Map.of("name","maintenance.example"))))));
        organization=rest.get(ADMIN+"/organizations?search=maintenance",admin).json().get(0).path("id").asText();
        ObjectNode policy=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(SetupPolicy.generic());
        policy.put("requireTwoSuccessfulTests",true);var caps=policy.putArray("maintenanceCapabilities");
        for(var cap:SetupPolicy.MaintenanceCapability.values())caps.add(cap.name());
        var result=rest.postJson(LINKS+"/profiles",admin,Rest.json(Map.of("name","Maintenance policy","policy",policy)));status(201,result);profile=result.json().path("id").asText();
    }
    @AfterClass public static void stop(){if(container!=null)container.stop();}

    @Before public void authenticate() { admin = rest.adminToken(); }

    @Test public void maintenanceDraftReloadInspectionAndStrictProofGate() {
        String alias=target();String id=provider(alias).path("internalId").asText();
        var link=link(id,"MAINTAIN");var browser=browser(link.path("ticket").asText());
        var draft=post(browser,"/draft",Map.of("providerType","oidc","maintenance",Map.of("displayName","Updated label","endpoints",Map.of("authorizationUrl","https://idp.example.com/new-authorize"))));status(200,draft);
        var read=rest.get(PUBLIC+"/session/draft",null,browser);status(200,read);
        assertEquals("Updated label",read.json().path("maintenance").path("displayName").asText());
        assertEquals("https://idp.example.com/new-authorize",read.json().path("maintenance").path("endpoints").path("authorizationUrl").asText());
        status(409,post(browser,"/activate",Map.of("acceptUntestedRisk",true)));
        var inspection=rest.get(PUBLIC+"/session/target-inspection",null,browser);status(200,inspection);
        assertFalse(inspection.body.contains("old-secret"));assertFalse(inspection.body.contains("policyHash"));assertFalse(inspection.body.contains("Fingerprint"));
        assertTrue(inspection.json().path("credentialPresent").path("clientSecret").asBoolean());
        assertTrue(inspection.json().path("clientSecretRotationSupported").asBoolean());
        assertFalse(inspection.json().path("certificateChangesSupported").asBoolean());
        assertEquals("Original",provider(alias).path("displayName").asText());
        status(200,rest.get(LINKS+"/targets/"+id+"/inspection?organizationId="+organization,admin));
        status(404,rest.get(LINKS+"/targets/"+id+"/inspection?organizationId=foreign",admin));
    }

    @Test public void competingUntestedRotationLinksCannotChangeCredentials() throws Exception {
        for (int attempt = 0; attempt < 3; attempt++) competingRotationAttempt();
    }

    @Test public void keepCorrectionPreservesTheFullEndpointWithoutSendingItsQueryToTheRecipient() {
        String tokenUrl = "https://idp.example.com/token";
        String liveUrl = tokenUrl + "?tenant=live";
        String stagedUrl = tokenUrl + "?tenant=pending%2Fwest";
        String alias = target(liveUrl);
        String id = provider(alias).path("internalId").asText();
        var rotation = browser(link(id, "ROTATE_CREDENTIALS").path("ticket").asText());
        var inspection = rest.get(PUBLIC + "/session/target-inspection", null, rotation);
        status(200, inspection);
        assertEquals(0, inspection.json().path("endpoints").size());
        var browser = browser(link(id, "MAINTAIN").path("ticket").asText());
        inspection = rest.get(PUBLIC + "/session/target-inspection", null, browser);
        status(200, inspection);
        assertEquals(tokenUrl, inspection.json().path("endpoints").path("tokenUrl").asText());
        var created = post(browser, "/draft", Map.of("providerType", "oidc",
                "maintenance", Map.of("endpoints", Map.of("tokenUrl", stagedUrl))));
        status(200, created);
        String redirect = created.json().path("redirectUri").asText();
        String pending = redirect.substring(redirect.indexOf("/broker/") + 8, redirect.lastIndexOf("/endpoint"));
        var saved = rest.get(PUBLIC + "/session/draft", null, browser);
        status(200, saved);
        assertFalse(saved.body.contains("tenant="));
        var edits = (ObjectNode) saved.json().path("maintenance");
        assertEquals("tokenUrl", edits.path("keepEndpoints").path(0).asText());
        edits.put("displayName", "Northstar Workforce");
        var corrected = rest.putJson(PUBLIC + "/session/draft", null, Rest.json(Map.of(
                "expectedDraftRevision", 1, "credentialAction", "KEEP", "draft", Map.of("providerType", "oidc", "maintenance", edits))), browser);
        status(200, corrected);
        assertFalse(corrected.body.contains("tenant="));
        assertEquals(stagedUrl, provider(pending).path("config").path("tokenUrl").asText());
        assertEquals(liveUrl, provider(alias).path("config").path("tokenUrl").asText());
    }
    private void competingRotationAttempt() throws Exception {
        String alias=target();String id=provider(alias).path("internalId").asText();
        var first=browser(link(id,"ROTATE_CREDENTIALS").path("ticket").asText());
        var second=browser(link(id,"ROTATE_CREDENTIALS").path("ticket").asText());
        status(200,post(first,"/draft",Map.of("providerType","oidc","rotation",Map.of("clientSecret","new-secret-one"))));
        status(200,post(second,"/draft",Map.of("providerType","oidc","rotation",Map.of("clientSecret","new-secret-two"))));
        var executor=java.util.concurrent.Executors.newFixedThreadPool(2);
        var barrier=new java.util.concurrent.CyclicBarrier(2);
        try {
            var a=executor.submit(()->{barrier.await();return post(first,"/activate",Map.of("acceptUntestedRisk",true));});
            var b=executor.submit(()->{barrier.await();return post(second,"/activate",Map.of("acceptUntestedRisk",true));});
            var responses=List.of(a.get(30,java.util.concurrent.TimeUnit.SECONDS),b.get(30,java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(responses.toString(),Set.of(409),responses.stream().map(r->r.status).collect(java.util.stream.Collectors.toSet()));
            for (var browser : List.of(first, second)) {
                var untouched=rest.get(PUBLIC+"/session/draft",null,browser);status(200,untouched);
                assertEquals("DRAFT_CREATED",untouched.json().path("status").asText());
                assertEquals(1,untouched.json().path("draftRevision").asLong());
            }
        } finally {executor.shutdownNow();}
        assertEquals(id,provider(alias).path("internalId").asText());
        assertFalse(rest.get(PUBLIC+"/session/target-inspection",null,second).json().path("drift").asBoolean());
    }

    @Test public void nativeSamlAddDraftTrustsOnlyNewSetAndHealthNeverReturnsDer() throws Exception {
        String oldCert=certificate("old"),newCert=certificate("new");
        String alias="maintenance-saml-"+UUID.randomUUID();
        status(201,rest.postJson(ADMIN+"/identity-provider/instances",admin,Rest.json(Map.of("alias",alias,"providerId","saml","enabled",true,"config",Map.of("idpEntityId","https://idp.example.com/saml","singleSignOnServiceUrl","https://idp.example.com/sso","validateSignature","true","signingCertificate",oldCert,"principalType","SUBJECT","postBindingAuthnRequest","true")))));
        status(204,rest.postJson(ADMIN+"/organizations/"+organization+"/identity-providers",admin,Rest.json(alias)));
        var browser=browser(link(provider(alias).path("internalId").asText(),"MAINTAIN").path("ticket").asText());
        var draft=post(browser,"/draft",Map.of("providerType","saml","maintenance",Map.of("certificateOperation","ADD","signingCertificates",List.of(newCert))));status(200,draft);
        String redirect=draft.json().path("redirectUri").asText();String pending=redirect.substring(redirect.indexOf("/broker/")+8,redirect.lastIndexOf("/endpoint"));
        String trust=provider(pending).path("config").path("signingCertificate").asText();
        assertEquals(normalized(newCert),trust);assertNotEquals(normalized(oldCert),trust);
        assertEquals("true",provider(pending).path("config").path("validateSignature").asText());
        assertEquals("true",provider(pending).path("config").path("postBindingAuthnRequest").asText());
        var inspection=rest.get(PUBLIC+"/session/target-inspection",null,browser);status(200,inspection);
        assertTrue(inspection.json().path("certificateChangesSupported").asBoolean());
        assertFalse(inspection.json().path("clientSecretRotationSupported").asBoolean());
        assertEquals(1,inspection.json().path("certificates").size());assertFalse(inspection.body.contains(normalized(oldCert)));
        var view=rest.get(PUBLIC+"/session/draft",null,browser);status(200,view);
        assertEquals("ADD",view.json().path("maintenance").path("certificateOperation").asText());
        assertEquals(normalized(newCert),view.json().path("maintenance").path("signingCertificates").get(0).asText());
        status(409,post(browser,"/activate",Map.of("acceptUntestedRisk",true)));
        assertEquals(oldCert,provider(alias).path("config").path("signingCertificate").asText());
    }

    static String certificate(String name) throws Exception {try(var in=MaintenanceE2EIT.class.getResourceAsStream("/certificates/maintenance-"+name+".pem")){return new String(in.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);}}
    static String normalized(String pem){return pem.replace("-----BEGIN CERTIFICATE-----","").replace("-----END CERTIFICATE-----","").replaceAll("\\s","");}

    @Test public void mapperAndRoutingDriftRejectBeforeDraftCreation() {
        String alias=target();String id=provider(alias).path("internalId").asText();
        var browser=browser(link(id,"MAINTAIN").path("ticket").asText());
        status(201,rest.postJson(ADMIN+"/identity-provider/instances/"+alias+"/mappers",admin,Rest.json(Map.of("name","admin-role","identityProviderAlias",alias,"identityProviderMapper","oidc-hardcoded-role-idp-mapper","config",Map.of("role","offline_access")))));
        status(409,post(browser,"/draft",Map.of("providerType","oidc","maintenance",Map.of("displayName","Changed"))));
        var second=browser(link(id,"MAINTAIN").path("ticket").asText());
        var org=(ObjectNode)rest.get(ADMIN+"/organizations/"+organization,admin).json();
        org.withArray("domains").addObject().put("name","routing-"+UUID.randomUUID()+".example");
        status(204,rest.putJson(ADMIN+"/organizations/"+organization,admin,org.toString()));
        status(409,post(second,"/draft",Map.of("providerType","oidc","maintenance",Map.of("displayName","Changed"))));
    }

    @Test public void associatedDraftCannotBeCorrectedOrRestarted() throws Exception {
        String alias=target();var browser=browser(link(provider(alias).path("internalId").asText(),"MAINTAIN").path("ticket").asText());
        var draft=post(browser,"/draft",Map.of("providerType","oidc","maintenance",Map.of("displayName","Pending")));status(200,draft);
        String redirect=draft.json().path("redirectUri").asText();String pending=redirect.substring(redirect.indexOf("/broker/")+8,redirect.lastIndexOf("/endpoint"));
        status(204,rest.postJson(ADMIN+"/organizations/"+organization+"/identity-providers",admin,Rest.json(pending)));
        var client=java.net.http.HttpClient.newHttpClient();
        var request=java.net.http.HttpRequest.newBuilder(java.net.URI.create(container.baseUrl()+PUBLIC+"/session/draft"))
                .header("Content-Type","application/json").header("Cookie",browser.get("Cookie")).header("X-IDP-Setup-CSRF",browser.get("X-IDP-Setup-CSRF"))
                .PUT(java.net.http.HttpRequest.BodyPublishers.ofString(Rest.json(Map.of("expectedDraftRevision",1,"credentialAction","KEEP","draft",Map.of("providerType","oidc","maintenance",Map.of("displayName","Unexpected")))))).build();
        assertEquals(409,client.send(request,java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode());
        status(409,post(browser,"/test",Map.of()));
        assertEquals("Pending",provider(pending).path("displayName").asText());
    }

    @Test public void sourceCorrectionsPreserveNativeMapperSyncModesAndOptions() throws Exception {
        for(String protocol:List.of("oidc","saml")) for(String mode:List.of("IMPORT","FORCE")) {
            String alias;
            if("oidc".equals(protocol)) alias=target();
            else {
                alias="maintenance-mapping-"+UUID.randomUUID();
                status(201,rest.postJson(ADMIN+"/identity-provider/instances",admin,Rest.json(Map.of("alias",alias,"providerId","saml","enabled",true,"config",Map.of("idpEntityId","https://idp.example.com/saml","singleSignOnServiceUrl","https://idp.example.com/sso","validateSignature","true","signingCertificate",certificate("old"))))));
                status(204,rest.postJson(ADMIN+"/organizations/"+organization+"/identity-providers",admin,Rest.json(alias)));
            }
            var config=new HashMap<>(Map.of("syncMode",mode,"user.attribute","email","owner.option","preserved"));
            config.put("oidc".equals(protocol)?"claim":"attribute.friendly.name","owner_email");
            status(201,rest.postJson(ADMIN+"/identity-provider/instances/"+alias+"/mappers",admin,Rest.json(Map.of("name","email","identityProviderAlias",alias,"identityProviderMapper",protocol+"-user-attribute-idp-mapper","config",config))));
            var original=rest.get(ADMIN+"/identity-provider/instances/"+alias+"/mappers",admin).json().get(0);
            var browser=browser(link(provider(alias).path("internalId").asText(),"MAINTAIN").path("ticket").asText());
            var edit=Map.of("providerType",protocol,"maintenance",Map.of("mappers",List.of(Map.of("userAttribute","email","attributeName","recipient_email"))));
            var response=post(browser,"/draft",edit);status(200,response);
            String redirect=response.json().path("redirectUri").asText();String pending=redirect.substring(redirect.indexOf("/broker/")+8,redirect.lastIndexOf("/endpoint"));
            var first=rest.get(ADMIN+"/identity-provider/instances/"+pending+"/mappers",admin).json().get(0);
            assertEquals(mode,first.path("config").path("syncMode").asText());
            assertEquals("preserved",first.path("config").path("owner.option").asText());
            assertFalse(first.path("config").has("attribute.friendly.name"));
            var correction=Map.of("providerType",protocol,"maintenance",Map.of("mappers",List.of(Map.of("userAttribute","email","attributeName","corrected_email"))));
            var request=java.net.http.HttpRequest.newBuilder(java.net.URI.create(container.baseUrl()+PUBLIC+"/session/draft"))
                    .header("Content-Type","application/json").header("Cookie",browser.get("Cookie")).header("X-IDP-Setup-CSRF",browser.get("X-IDP-Setup-CSRF"))
                    .PUT(java.net.http.HttpRequest.BodyPublishers.ofString(Rest.json(Map.of("expectedDraftRevision",1,"credentialAction","KEEP","draft",correction)))).build();
            var corrected=java.net.http.HttpClient.newHttpClient().send(request,java.net.http.HttpResponse.BodyHandlers.ofString());
            assertEquals(corrected.body(),200,corrected.statusCode());
            var after=rest.get(ADMIN+"/identity-provider/instances/"+pending+"/mappers",admin).json().get(0);
            assertEquals(mode,after.path("config").path("syncMode").asText());assertEquals("preserved",after.path("config").path("owner.option").asText());
            assertEquals("corrected_email",after.path("config").path("oidc".equals(protocol)?"claim":"attribute.name").asText());
            assertFalse(after.path("config").has("attribute.friendly.name"));
            assertEquals(original,rest.get(ADMIN+"/identity-provider/instances/"+alias+"/mappers",admin).json().get(0));
        }
    }
    static String target(){
        return target("https://idp.example.com/token");
    }
    static String target(String tokenUrl){
        String alias="maintenance-"+UUID.randomUUID();
        status(201,rest.postJson(ADMIN+"/identity-provider/instances",admin,Rest.json(Map.of("alias",alias,"providerId","oidc","enabled",true,"displayName","Original","config",Map.of("issuer","https://idp.example.com","authorizationUrl","https://idp.example.com/authorize","tokenUrl",tokenUrl,"jwksUrl","https://idp.example.com/jwks","clientId","fixed-client","clientSecret","old-secret","clientAuthMethod","client_secret_post","validateSignature","true","useJwksUrl","true")))));
        status(204,rest.postJson(ADMIN+"/organizations/"+organization+"/identity-providers",admin,Rest.json(alias)));return alias;
    }
    static JsonNode provider(String alias){var response=rest.get(ADMIN+"/identity-provider/instances/"+alias,admin);status(200,response);return response.json();}
    static JsonNode link(String target,String purpose){
        Map<String,Object> body=new HashMap<>();body.put("purpose",purpose);body.put("targetIdentityProviderId",target);
        if("MAINTAIN".equals(purpose)){body.put("profileId",profile);body.put("profileRevision",1);}
        var response=rest.postJson(LINKS,admin,Rest.json(body));status(201,response);return response.json();
    }
    static Map<String,String> browser(String ticket){var response=rest.postJson(PUBLIC+"/exchange",null,Rest.json(Map.of("ticket",ticket)));status(200,response);return Map.of("Cookie",response.header("Set-Cookie").split(";",2)[0],"X-IDP-Setup-CSRF",response.json().path("csrfToken").asText());}
    static Rest.Resp post(Map<String,String> browser,String path,Object body){return rest.postJson(PUBLIC+"/session"+path,null,Rest.json(body),browser);}
    static void status(int expected,Rest.Resp response){assertEquals(response.body,expected,response.status);}
}
