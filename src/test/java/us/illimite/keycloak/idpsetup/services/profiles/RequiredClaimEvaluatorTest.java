package us.illimite.keycloak.idpsetup.services.profiles;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

public class RequiredClaimEvaluatorTest {
    private static final String SECRET = "person-secret@example.invalid";
    private static SetupMappingSelection.Selection rule(SetupPolicy.SourceKind kind, String name) {
        return new SetupMappingSelection.Selection("mail", "Work email", "email", true,
                new SetupPolicy.MappingSource(kind, name));
    }
    @Test public void oidcRequiresExactlyOneNonblankValueAndNeverLeaksIt() {
        var selection = List.of(rule(SetupPolicy.SourceKind.OIDC_CLAIM, "mail"));
        assertTrue(RequiredClaimEvaluator.evaluate(selection, Map.of("mail", SECRET), null).passed());
        var absent = RequiredClaimEvaluator.evaluate(selection, Map.of(), null);
        assertFalse(absent.passed());
        assertFalse(RequiredClaimEvaluator.evaluate(selection, Map.of("mail", List.of(SECRET, "other")), null).passed());
        assertFalse(absent.toString().contains(SECRET));
        assertFalse(RequiredClaimEvaluator.evaluate(selection, Map.of("mail", SECRET), null).toString().contains(SECRET));
    }
    @Test public void samlNameAndFriendlyNameRequireExactSingleAttributeValue() {
        var name = List.of(rule(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "urn:mail"));
        var friendly = List.of(rule(SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME, "mailFriendly"));
        var attrs = List.of(new RequiredClaimEvaluator.SamlAttribute("urn:mail", "mailFriendly", List.of(SECRET)));
        assertTrue(RequiredClaimEvaluator.evaluate(name, null, attrs).passed());
        assertTrue(RequiredClaimEvaluator.evaluate(friendly, null, attrs).passed());
        assertTrue(RequiredClaimEvaluator.evaluate(name, null,
                List.of(new RequiredClaimEvaluator.SamlAttribute("urn:mail", "urn:mail", List.of(SECRET)))).passed());
        assertFalse(RequiredClaimEvaluator.evaluate(name, null, List.of(attrs.get(0), attrs.get(0))).passed());
        assertFalse(RequiredClaimEvaluator.evaluate(friendly, null,
                List.of(new RequiredClaimEvaluator.SamlAttribute("urn:mail", "other", List.of(SECRET)))).passed());
    }
    @Test public void samlNameSelectorRejectsCollisionWithAnotherFriendlyName() {
        var selected = List.of(rule(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME, "workMail"));
        var attributes = List.of(new RequiredClaimEvaluator.SamlAttribute("workMail", "first", List.of(SECRET)),
                new RequiredClaimEvaluator.SamlAttribute("urn:other", "workMail", List.of("different")));
        assertFalse(RequiredClaimEvaluator.evaluate(selected, null, attributes).passed());
    }
    @Test public void samlFriendlyNameSelectorRejectsCollisionWithAnotherName() {
        var selected = List.of(rule(SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME, "workMail"));
        var attributes = List.of(new RequiredClaimEvaluator.SamlAttribute("urn:good", "workMail", List.of(SECRET)),
                new RequiredClaimEvaluator.SamlAttribute("workMail", "other", List.of("different")));
        assertFalse(RequiredClaimEvaluator.evaluate(selected, null, attributes).passed());
    }
}
