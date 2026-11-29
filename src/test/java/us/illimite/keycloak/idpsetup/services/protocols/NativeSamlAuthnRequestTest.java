/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.services.protocols;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.io.ByteArrayInputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

import javax.xml.parsers.DocumentBuilderFactory;

import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.RuntimeDelegate;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.util.IdentityBrokerState;
import org.keycloak.broker.saml.SAMLIdentityProvider;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.w3c.dom.Element;

import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Exercises the real native request serializer, without an upstream IdP that overrides its binding. */
public class NativeSamlAuthnRequestTest {
    private static RuntimeDelegate previousRuntime;

    @BeforeClass
    public static void responseRuntime() {
        previousRuntime = RuntimeDelegate.getInstance();
        RuntimeDelegate.setInstance(new org.jboss.resteasy.reactive.common.jaxrs.RuntimeDelegateImpl() {
            @Override public Response.ResponseBuilder createResponseBuilder() { return new TestResponseBuilder(); }
        });
    }

    @AfterClass
    public static void restoreRuntime() {
        RuntimeDelegate.setInstance(previousRuntime);
    }

    private static class TestResponseBuilder extends org.jboss.resteasy.reactive.common.jaxrs.AbstractResponseBuilder {
        @Override public Response.ResponseBuilder location(URI value) { return header("Location", value); }
        @Override public Response.ResponseBuilder contentLocation(URI value) { return header("Content-Location", value); }
        @Override protected TestResponseBuilder doClone() { return new TestResponseBuilder(); }
    }

    @Test
    public void newSamlDraftRequestsPostResponsesWithExactAcsAndForcedAuthentication() throws Exception {
        for (String base : List.of("https://broker.example/", "https://broker.example/auth/")) {
            SamlConfigurationPolicy policy = new SamlConfigurationPolicy(new OutboundNetworkPolicy(
                    Set.of(), List.of(), false,
                    host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") }));
            SAMLIdentityProviderConfig config = new SAMLIdentityProviderConfig();
            config.setAlias("setup-draft");
            config.setConfig(new HashMap<>(policy.create(SamlConfigurationPolicyTest.validSaml())));

            RealmModel realm = proxy(RealmModel.class, (p, method, args) ->
                    "getName".equals(method.getName()) ? "customer" : null);
            UriInfo uri = proxy(UriInfo.class, (p, method, args) ->
                    "getBaseUri".equals(method.getName()) ? URI.create(base) : null);
            Map<String, String> notes = new HashMap<>();
            notes.put("prompt", "login");
            AuthenticationSessionModel authentication = proxy(AuthenticationSessionModel.class,
                    (p, method, args) -> switch (method.getName()) {
                        case "getProtocol" -> "openid-connect";
                        case "getClientNote" -> notes.get(args[0]);
                        case "setClientNote" -> { notes.put((String) args[0], (String) args[1]); yield null; }
                        default -> null;
                    });
            // Only native session infrastructure is substituted; policy, request construction and encoding are real.
            LoginProtocol login = new OIDCLoginProtocol(null, realm, uri, null, null);
            KeycloakSessionFactory factory = proxy(KeycloakSessionFactory.class, (p, method, args) ->
                    "getProviderFactoriesStream".equals(method.getName()) ? Stream.empty() : null);
            KeycloakSession session = proxy(KeycloakSession.class, (p, method, args) -> switch (method.getName()) {
                case "getProvider" -> args[0] == LoginProtocol.class ? login : null;
                case "getKeycloakSessionFactory" -> factory;
                default -> null;
            });
            String callback = base + "realms/customer/broker/setup-draft/endpoint";
            AuthenticationRequest request = new AuthenticationRequest(session, realm, authentication, null,
                    uri, IdentityBrokerState.decoded("state", null, "client", "tab", null), callback);

            try (Response response = new SAMLIdentityProvider(session, config, null).performLogin(request)) {
                assertEquals(302, response.getStatus());
                Element authnRequest = decodeRedirectRequest(response.getLocation());
                assertEquals("AuthnRequest", authnRequest.getLocalName());
                assertEquals("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                        authnRequest.getAttribute("ProtocolBinding"));
                assertEquals(callback, authnRequest.getAttribute("AssertionConsumerServiceURL"));
                assertEquals("true", authnRequest.getAttribute("ForceAuthn"));
                assertEquals("https://idp.example/saml/sso", authnRequest.getAttribute("Destination"));
                assertEquals(authnRequest.getAttribute("ID"), notes.get("SAML_REQUEST_ID_BROKER"));
            }
        }
    }

    private static Element decodeRedirectRequest(URI location) throws Exception {
        String encoded = null;
        for (String parameter : location.getRawQuery().split("&")) {
            String[] parts = parameter.split("=", 2);
            if ("SAMLRequest".equals(parts[0])) encoded = URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
        }
        assertNotNull("Native redirect must carry its serialized AuthnRequest", encoded);
        byte[] compressed = Base64.getDecoder().decode(encoded);
        DocumentBuilderFactory xml = DocumentBuilderFactory.newInstance();
        xml.setNamespaceAware(true);
        xml.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        try (InflaterInputStream stream = new InflaterInputStream(new ByteArrayInputStream(compressed),
                new Inflater(true))) {
            return xml.newDocumentBuilder().parse(stream).getDocumentElement();
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler);
    }
}
