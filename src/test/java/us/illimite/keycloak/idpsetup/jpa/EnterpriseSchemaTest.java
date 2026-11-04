package us.illimite.keycloak.idpsetup.jpa;

import static org.junit.Assert.*;
import java.lang.reflect.Field;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import jakarta.persistence.Column;
import jakarta.persistence.Table;
import org.junit.Test;
import org.w3c.dom.Element;

/** Guards the extension's actual entity contribution and fresh database schema against drift. */
public class EnterpriseSchemaTest {
    @Test public void freshSchemaAndEntityContributionContainNoDirectoryStorage() throws Exception {
        for (Class<?> entity : new SetupLinkJpaEntityProvider().getEntities()) {
            Table table = entity.getAnnotation(Table.class);
            if (table != null) assertFalse(table.name(), table.name().startsWith("IDP_DIRECTORY_"));
        }
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        try (var input = getClass().getClassLoader().getResourceAsStream("META-INF/idp-setup-changelog.xml")) {
            var tables = factory.newDocumentBuilder().parse(input).getElementsByTagName("createTable");
            for (int i = 0; i < tables.getLength(); i++) {
                String name = ((Element) tables.item(i)).getAttribute("tableName");
                assertFalse(name, name.startsWith("IDP_DIRECTORY_"));
                assertFalse(name, name.startsWith("IDP_PROVISION_"));
            }
        }
    }
    @Test public void everyRegisteredEntityColumnIsCreatedWithItsCurrentTypeAndNullability() throws Exception {
        var registered = new SetupLinkJpaEntityProvider().getEntities();
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        try (var input = getClass().getClassLoader().getResourceAsStream("META-INF/idp-setup-changelog.xml")) {
            assertNotNull(input);
            var document = factory.newDocumentBuilder().parse(input);
            var tables = document.getElementsByTagName("createTable");
            for (Class<?> entity : registered) {
                String tableName = entity.getAnnotation(Table.class).name();
                Element table = null;
                for (int i = 0; i < tables.getLength(); i++) {
                    Element candidate = (Element) tables.item(i);
                    if (tableName.equals(candidate.getAttribute("tableName"))) table = candidate;
                }
                assertNotNull("Missing table " + tableName, table);
                Map<String, Element> columns = new HashMap<>();
                var nodes = table.getElementsByTagName("column");
                for (int i = 0; i < nodes.getLength(); i++) {
                    Element column = (Element) nodes.item(i);
                    columns.put(column.getAttribute("name"), column);
                }
                var additions = document.getElementsByTagName("addColumn");
                for (int i = 0; i < additions.getLength(); i++) {
                    var addition = (Element) additions.item(i);
                    if (!tableName.equals(addition.getAttribute("tableName"))) continue;
                    var added = addition.getElementsByTagName("column");
                    for (int j = 0; j < added.getLength(); j++) {
                        var column = (Element) added.item(j);
                        columns.put(column.getAttribute("name"), column);
                    }
                }
                for (Field field : entity.getDeclaredFields()) {
                    Column mapping = field.getAnnotation(Column.class);
                    if (mapping == null || field.isAnnotationPresent(jakarta.persistence.ElementCollection.class)) continue;
                    Element column = columns.get(mapping.name());
                    assertNotNull(tableName + "." + mapping.name(), column);
                    if (!mapping.nullable()) {
                        var constraints = column.getElementsByTagName("constraints");
                        assertEquals(tableName + "." + mapping.name() + " nullability", 1, constraints.getLength());
                        assertEquals("false", ((Element) constraints.item(0)).getAttribute("nullable"));
                    }
                    if (field.getType() == String.class && mapping.columnDefinition().isBlank())
                        assertEquals(tableName + "." + mapping.name() + " length", "VARCHAR(" + mapping.length() + ")", column.getAttribute("type").replace("${idpUnicodeVarchar}", "VARCHAR"));
                }
            }
        }
    }
}
