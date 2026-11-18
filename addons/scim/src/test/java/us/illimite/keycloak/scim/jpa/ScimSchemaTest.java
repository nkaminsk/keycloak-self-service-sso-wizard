package us.illimite.keycloak.scim.jpa;
import org.junit.Test;
import static org.junit.Assert.*;
import jakarta.persistence.*;
import java.util.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.XMLConstants;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
/** Fresh-install contract: one changeSet whose tables match the entities column for column. */
public class ScimSchemaTest {
 private static Document changelog()throws Exception{
  var factory=DocumentBuilderFactory.newInstance();factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
  try(var input=ScimSchemaTest.class.getClassLoader().getResourceAsStream(new ScimJpaEntityProvider().getChangelogLocation())){assertNotNull(input);return factory.newDocumentBuilder().parse(input);}
 }
 private static Map<String,Element> columns(Document document,String table){
  var tables=document.getElementsByTagName("createTable");
  for(int i=0;i<tables.getLength();i++){var candidate=(Element)tables.item(i);if(!candidate.getAttribute("tableName").equals(table))continue;
   Map<String,Element> columns=new LinkedHashMap<>();var list=candidate.getElementsByTagName("column");
   for(int j=0;j<list.getLength();j++){var col=(Element)list.item(j);columns.put(col.getAttribute("name"),col);}return columns;}
  throw new AssertionError("missing table "+table);
 }
 private static boolean notNull(Element column){var constraints=column.getElementsByTagName("constraints");return constraints.getLength()>0&&"false".equals(((Element)constraints.item(0)).getAttribute("nullable"));}
 @Test public void freshInstallHasOneChangeSetMatchingEveryEntityColumnAndNullability()throws Exception{
  var document=changelog();var provider=new ScimJpaEntityProvider();
  assertEquals("fresh installations have one changeSet and no upgrade path",1,document.getElementsByTagName("changeSet").getLength());
  assertEquals(0,document.getElementsByTagName("addColumn").getLength());
  for(var entity:provider.getEntities()){
   String name=entity.getAnnotation(Table.class).name();
   var columns=columns(document,name);Set<String> mapped=new HashSet<>();
   for(var field:entity.getDeclaredFields()){var mapping=field.getAnnotation(Column.class);if(mapping==null)continue;mapped.add(mapping.name());
    var col=columns.get(mapping.name());assertNotNull(name+"."+mapping.name(),col);
    if(field.getType()==String.class)assertEquals(name+"."+mapping.name(),"VARCHAR("+mapping.length()+")",col.getAttribute("type"));
    if(field.getAnnotation(Id.class)==null)assertEquals(name+"."+mapping.name()+" nullability",!mapping.nullable(),notNull(col));}
   assertEquals(name+" has no unmapped columns",columns.keySet(),mapped);
  }
 }
 @Test public void teardownIndexSupportsTheActiveGroupFirstBatch()throws Exception{
  var indexes=changelog().getElementsByTagName("createIndex");
  for(int i=0;i<indexes.getLength();i++){
   var index=(Element)indexes.item(i);
   if(!"IDX_PROV_RES_TEARDOWN".equals(index.getAttribute("indexName")))continue;
   assertEquals("IDP_PROVISION_RESOURCE",index.getAttribute("tableName"));
   var fields=index.getElementsByTagName("column");
   var names=new ArrayList<String>();
   for(int j=0;j<fields.getLength();j++)names.add(((Element)fields.item(j)).getAttribute("name"));
   assertEquals(List.of("REALM_ID","CONNECTION_ID","ACTIVE","DELETED","KIND","ID"),names);
   return;
  }
  fail("missing teardown index");
 }
 @Test public void aRealmWideConnectionIsStoredWithoutAnOrganization()throws Exception{
  assertFalse("empty organization means a realm-wide connection",notNull(columns(changelog(),"IDP_PROVISION_CONNECTION").get("ORG_ID")));
 }
}
