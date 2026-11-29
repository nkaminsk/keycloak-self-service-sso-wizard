/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.services.protocols;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.ErrorHandler;
import org.xml.sax.SAXParseException;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

/** Bounded local parsing for uploaded metadata. This class performs no network requests. */
public final class SecureMetadataParser {

    private static final int MAX_SAML_BYTES = 128 * 1024;
    private static final int MAX_OIDC_BYTES = 64 * 1024;
    private static final String SAML_METADATA_NS = "urn:oasis:names:tc:SAML:2.0:metadata";
    private static final String XML_SIGNATURE_NS = "http://www.w3.org/2000/09/xmldsig#";
    private static final Set<String> SUPPORTED_SAML_BINDINGS = Set.of(
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
    private static final String REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

    private SecureMetadataParser() {}

    public record SamlMetadata(
            String entityId,
            String singleSignOnServiceUrl,
            String singleLogoutServiceUrl,
            String singleSignOnServiceBinding,
            String singleLogoutServiceBinding,
            String nameIdPolicyFormat,
            boolean wantAuthnRequestsSigned,
            List<String> signingCertificates) {
        public SamlMetadata {
            signingCertificates = List.copyOf(signingCertificates);
        }
    }

    public record OidcDiscovery(
            String issuer,
            String authorizationUrl,
            String tokenUrl,
            String userInfoUrl,
            String jwksUrl) {}

    public static SamlMetadata parseSaml(String xml) {
        return parseSaml(xml, null);
    }

    static SamlMetadata parseSaml(String xml, String preferredSsoBinding) {
        byte[] bytes = bounded(xml, MAX_SAML_BYTES, "metadata_too_large");
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");

            var builder = factory.newDocumentBuilder();
            builder.setErrorHandler(new ErrorHandler() {
                @Override public void warning(SAXParseException exception) throws SAXParseException {
                    throw exception;
                }
                @Override public void error(SAXParseException exception) throws SAXParseException {
                    throw exception;
                }
                @Override public void fatalError(SAXParseException exception) throws SAXParseException {
                    throw exception;
                }
            });
            Document document = builder.parse(new ByteArrayInputStream(bytes));
            Element root = document.getDocumentElement();
            if (!SAML_METADATA_NS.equals(root.getNamespaceURI())
                    || !"EntityDescriptor".equals(root.getLocalName())) {
                throw invalidSaml();
            }
            String entityId = requiredAttribute(root, "entityID");
            List<Element> descriptors = elements(root, SAML_METADATA_NS, "IDPSSODescriptor");
            if (descriptors.size() != 1) {
                throw invalidSaml();
            }
            Element descriptor = descriptors.get(0);
            SamlEndpoint sso = supportedEndpoint(descriptor, "SingleSignOnService", true, preferredSsoBinding);
            SamlEndpoint slo = supportedEndpoint(descriptor, "SingleLogoutService", false, null);
            String nameId = firstText(descriptor, SAML_METADATA_NS, "NameIDFormat");
            List<String> certificates = signingCertificates(descriptor);
            if (certificates.isEmpty() || certificates.size() > 5) {
                throw invalidSaml();
            }
            return new SamlMetadata(entityId, sso.location(), slo == null ? null : slo.location(),
                    sso.binding(), slo == null ? null : slo.binding(), nameId,
                    booleanAttribute(descriptor, "WantAuthnRequestsSigned"), certificates);
        } catch (ProtocolValidationException e) {
            throw e;
        } catch (Exception e) {
            throw invalidSaml();
        }
    }

    public static OidcDiscovery parseOidcDiscovery(String json) {
        byte[] bytes = bounded(json, MAX_OIDC_BYTES, "discovery_too_large");
        try {
            JsonFactory factory = JsonFactory.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .streamReadConstraints(StreamReadConstraints.builder()
                            .maxNestingDepth(20).maxStringLength(2048).maxNumberLength(128).build())
                    .build();
            ObjectMapper mapper = new ObjectMapper(factory)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
            JsonNode root = mapper.readTree(bytes);
            if (root == null || !root.isObject()) {
                throw invalidOidc();
            }
            return new OidcDiscovery(
                    requiredText(root, "issuer"),
                    requiredText(root, "authorization_endpoint"),
                    requiredText(root, "token_endpoint"),
                    optionalText(root, "userinfo_endpoint"),
                    requiredText(root, "jwks_uri"));
        } catch (ProtocolValidationException e) {
            throw e;
        } catch (Exception e) {
            throw invalidOidc();
        }
    }

    private static byte[] bounded(String value, int maxBytes, String tooLargeCode) {
        if (value == null || value.isBlank()) {
            throw ProtocolValidationException.invalid("metadata");
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxBytes) {
            throw ProtocolValidationException.code(tooLargeCode, "Metadata exceeds the size limit");
        }
        return bytes;
    }

    private record SamlEndpoint(String binding, String location) {}

    private static SamlEndpoint supportedEndpoint(Element descriptor, String localName, boolean required, String preferredBinding) {
        Map<String, String> locationsByBinding = new LinkedHashMap<>();
        List<Element> endpoints = elements(descriptor, SAML_METADATA_NS, localName);
        for (Element endpoint : endpoints) {
            String binding = endpoint.getAttribute("Binding");
            if (binding.isBlank()) {
                throw invalidSaml();
            }
            if (SUPPORTED_SAML_BINDINGS.contains(binding)) {
                String location = requiredAttribute(endpoint, "Location");
                String previous = locationsByBinding.putIfAbsent(binding, location);
                if (previous != null && !previous.equals(location)) {
                    throw invalidSaml();
                }
            }
        }
        if (locationsByBinding.isEmpty() && (required || !endpoints.isEmpty())) {
            throw invalidSaml();
        }
        if (locationsByBinding.isEmpty()) return null;
        if (preferredBinding != null) {
            if (!locationsByBinding.containsKey(preferredBinding))
                throw ProtocolValidationException.code("metadata_mismatch", "Metadata conflicts with explicit fields");
            return new SamlEndpoint(preferredBinding, locationsByBinding.get(preferredBinding));
        }
        // Preserve the endpoint's binding; prefer Redirect consistently when both are advertised.
        String binding = locationsByBinding.containsKey(REDIRECT_BINDING) ? REDIRECT_BINDING
                : locationsByBinding.keySet().iterator().next();
        return new SamlEndpoint(binding, locationsByBinding.get(binding));
    }

    private static List<String> signingCertificates(Element descriptor) {
        LinkedHashSet<String> certificates = new LinkedHashSet<>();
        for (Element key : elements(descriptor, SAML_METADATA_NS, "KeyDescriptor")) {
            String use = key.getAttribute("use");
            if (!use.isBlank() && !"signing".equals(use)) {
                continue;
            }
            for (Element certificate : elements(key, XML_SIGNATURE_NS, "X509Certificate")) {
                certificates.add(normalizeCertificate(certificate.getTextContent()));
                if (certificates.size() > 5) {
                    throw invalidSaml();
                }
            }
        }
        return List.copyOf(certificates);
    }

    private static String normalizeCertificate(String value) {
        try {
            String base64 = value == null ? "" : value.replaceAll("\\s", "");
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(base64)));
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (Exception e) {
            throw invalidSaml();
        }
    }

    private static List<Element> elements(Element parent, String namespace, String localName) {
        NodeList nodes = parent.getElementsByTagNameNS(namespace, localName);
        List<Element> elements = new ArrayList<>(nodes.getLength());
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node instanceof Element element) {
                elements.add(element);
            }
        }
        return elements;
    }

    private static String requiredAttribute(Element element, String name) {
        String value = element.getAttribute(name);
        if (value == null || value.isBlank() || value.length() > 2048) {
            throw invalidSaml();
        }
        return value.trim();
    }

    private static boolean booleanAttribute(Element element, String name) {
        if (!element.hasAttribute(name)) return false;
        return switch (element.getAttribute(name).trim()) {
            case "true", "1" -> true;
            case "false", "0" -> false;
            default -> throw invalidSaml();
        };
    }

    private static String firstText(Element parent, String namespace, String localName) {
        List<Element> values = elements(parent, namespace, localName);
        if (values.isEmpty()) return null;
        String text = values.get(0).getTextContent();
        return text == null || text.isBlank() ? null : text.trim();
    }

    private static String requiredText(JsonNode root, String field) {
        String value = optionalText(root, field);
        if (value == null) throw invalidOidc();
        return value;
    }

    private static String optionalText(JsonNode root, String field) {
        JsonNode value = root.get(field);
        if (value == null || value.isNull()) return null;
        if (!value.isTextual() || value.asText().isBlank() || value.asText().length() > 2048) {
            throw invalidOidc();
        }
        return value.asText().trim();
    }

    private static ProtocolValidationException invalidSaml() {
        return ProtocolValidationException.code("invalid_saml_metadata", "SAML metadata is invalid");
    }

    private static ProtocolValidationException invalidOidc() {
        return ProtocolValidationException.code("invalid_oidc_discovery", "OIDC discovery is invalid");
    }
}
