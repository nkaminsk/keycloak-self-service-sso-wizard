package us.illimite.keycloak.idpsetup.models.probes;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;
import javax.xml.datatype.DatatypeFactory;
import org.junit.Test;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.saml.SAMLEndpoint;
import org.keycloak.dom.saml.v2.assertion.*;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.representations.IDToken;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.services.probes.ProbeDetailsCapture;

public class ProbeDetailsTest {
    @Test
    public void showsVerifiedClaimsAndUserInfoWithoutCopyingTokensOrCredentials() throws Exception {
        var broker = broker("oidc");
        broker.getIdpConfig().getConfig().put("clientSecret", "private-client-credential");
        IDToken token = new IDToken();
        token.setSubject("person-123"); token.setEmail("person@example.test");
        token.getOtherClaims().put("roles", List.of("editor", "reader"));
        token.getOtherClaims().put("active", false); token.getOtherClaims().put("count", 0);
        token.getOtherClaims().put("nested", Map.of("clientSecret", "private-client-credential", "team", "Support"));
        token.getOtherClaims().put("echo", "prefix private-access-token suffix");
        token.getOtherClaims().put("debug", "-----BEGIN EC PRIVATE KEY----- hidden-key");
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        broker.getContextData().put(OIDCIdentityProvider.USER_INFO,
                JsonSerialization.mapper.readTree("{\"department\":\"Research\",\"refresh_token\":\"hidden-refresh\"}"));
        AccessTokenResponse response = new AccessTokenResponse();
        response.setToken("private-access-token"); response.setRefreshToken("hidden-refresh"); response.setIdToken("hidden-id-token");
        broker.getContextData().put(OIDCIdentityProvider.FEDERATED_ACCESS_TOKEN_RESPONSE, response);
        broker.getContextData().put(OIDCIdentityProvider.FEDERATED_ID_TOKEN, "hidden-id-token");
        broker.getContextData().put("unverified-debug", "not-a-verified-claim");
        String json = JsonSerialization.writeValueAsString(ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", "person@example.test"), 1));
        for (String visible : new String[] { "person-123", "person@example.test", "Research", "editor", "false", "Support" }) assertTrue(visible, json.contains(visible));
        for (String secret : new String[] { "private-client-credential", "private-access-token", "hidden-refresh", "hidden-id-token", "not-a-verified-claim", "hidden-key" }) assertFalse(secret, json.contains(secret));
        assertTrue(json.contains("[redacted]"));
    }

    @Test
    public void preservesDuplicateSamlNamesFriendlyNamesAndMultipleValues() throws Exception {
        var broker = broker("saml");
        AssertionType assertion = new AssertionType("a", DatatypeFactory.newInstance().newXMLGregorianCalendar());
        AttributeStatementType statement = new AttributeStatementType();
        for (String value : List.of("one", "two")) {
            AttributeType attribute = new AttributeType("urn:example:groups");
            attribute.setFriendlyName("groups"); attribute.addAttributeValue(value);
            statement.addAttribute(new AttributeStatementType.ASTChoiceType(attribute));
        }
        assertion.addStatement(statement);
        broker.getContextData().put(SAMLEndpoint.SAML_ASSERTION, assertion);
        var details = ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", null, "persistent", true), 2);
        var claims = details.sources().stream().filter(source -> source.label().equals("SAML attributes")).findFirst().orElseThrow().claims();
        assertEquals(2, claims.size());
        assertEquals("groups", claims.get(0).friendlyName());
        String json = JsonSerialization.writeValueAsString(details);
        assertTrue(json.contains("one")); assertTrue(json.contains("two")); assertTrue(json.contains("person-123"));
    }

    @Test
    public void boundsLargeNestedResponsesAndMarksTruncation() throws Exception {
        var broker = broker("oidc");
        IDToken token = new IDToken();
        for (int i = 0; i < 500; i++) token.getOtherClaims().put("claim-" + i, "x".repeat(10000));
        token.getOtherClaims().put("nested", Map.of("a", Map.of("b", Map.of("c", Map.of("d", Map.of("e", "deep"))))));
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        var details = ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", null), 1);
        assertTrue(details.truncated());
        assertEquals("person-123", details.userId());
        assertTrue(JsonSerialization.writeValueAsBytes(details).length <= 65536);
    }

    static BrokeredIdentityContext broker(String protocol) {
        IdentityProviderModel provider = new IdentityProviderModel(); provider.setProviderId(protocol); provider.setEnabled(true);
        return new BrokeredIdentityContext("person-123", provider);
    }
    @Test
    public void preservesLargeNumericClaimsWithoutBrowserRounding() {
        var broker = broker("oidc");
        IDToken token = new IDToken(); token.getOtherClaims().put("employeeId", new java.math.BigInteger("9223372036854775807"));
        broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
        var details = ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", null), 1);
        var claim = details.sources().get(0).claims().stream().filter(item -> item.name().equals("employeeId")).findFirst().orElseThrow();
        assertEquals("9223372036854775807", claim.valueJson());
    }
    @Test
    public void redactsKnownCredentialsInNumericBooleanAndShortEmbeddedValues() {
        for (Object value : new Object[] { new java.math.BigInteger("1234567890123456"), true, false, "prefix abc123 suffix" }) {
            var broker = broker("oidc");
            String secret = value instanceof String ? "abc123" : value.toString();
            broker.getIdpConfig().getConfig().put("clientSecret", secret);
            IDToken token = new IDToken(); token.getOtherClaims().put("echo", value);
            broker.getContextData().put(OIDCIdentityProvider.VALIDATED_ID_TOKEN, token);
            var details = ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", null), 1);
            var claim = details.sources().get(0).claims().stream().filter(item -> item.name().equals("echo")).findFirst().orElseThrow();
            assertEquals("\"[redacted]\"", claim.valueJson());
        }
    }
    @Test
    public void doesNotFlattenStructuredSamlXmlIntoUnlabelledCredentialValues() throws Exception {
        var broker = broker("saml");
        var document = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        var complex = document.createElement("profile"); var password = document.createElement("password");
        password.setTextContent("hidden-xml-secret"); complex.appendChild(password);
        var plain = document.createElement("AttributeValue"); plain.setTextContent("Research");
        var assertion = new AssertionType("a", DatatypeFactory.newInstance().newXMLGregorianCalendar());
        var statement = new AttributeStatementType();
        for (var node : List.of(complex, plain)) {
            var attribute = new AttributeType(node.getNodeName()); attribute.addAttributeValue(node);
            statement.addAttribute(new AttributeStatementType.ASTChoiceType(attribute));
        }
        assertion.addStatement(statement); broker.getContextData().put(SAMLEndpoint.SAML_ASSERTION, assertion);
        var details = ProbeDetailsCapture.capture(broker, new ProbePayload("person-123", null), 1);
        String json = JsonSerialization.writeValueAsString(details);
        assertFalse(json.contains("hidden-xml-secret")); assertTrue(json.contains("Research")); assertTrue(details.truncated());
    }
}
