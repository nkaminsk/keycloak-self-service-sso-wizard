package us.illimite.keycloak.scim.models.db;

import static org.junit.Assert.*;

import org.junit.Test;
import jakarta.persistence.*;
import java.util.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.XMLConstants;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import us.illimite.keycloak.scim.providers.jpa.ScimJpaEntityProvider;

/** Check the installed schema, including existing databases upgraded from v0. */
public class ScimSchemaTest {
 private static Document changelog()throws Exception{
  var factory=DocumentBuilderFactory.newInstance();factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
  try(var input=ScimSchemaTest.class.getClassLoader().getResourceAsStream(new ScimJpaEntityProvider().getChangelogLocation())){assertNotNull(input);return factory.newDocumentBuilder().parse(input);}
 }
 private static Map<String,Element> columns(Document document,String table){
  Map<String,Element> columns=new LinkedHashMap<>();
  for(var operation:List.of("createTable","addColumn")){
   var changes=document.getElementsByTagName(operation);
   for(int i=0;i<changes.getLength();i++){var candidate=(Element)changes.item(i);if(!candidate.getAttribute("tableName").equals(table))continue;
    var list=candidate.getElementsByTagName("column");
    for(int j=0;j<list.getLength();j++){var col=(Element)list.item(j);assertNull(columns.put(col.getAttribute("name"),col));}}
  }
  assertFalse("missing table "+table,columns.isEmpty());return columns;
 }
 private static boolean notNull(Element column){var constraints=column.getElementsByTagName("constraints");return constraints.getLength()>0&&"false".equals(((Element)constraints.item(0)).getAttribute("nullable"));}
 @Test public void installedSchemaMatchesEveryEntityColumnAndNullability()throws Exception{
  var document=changelog();var provider=new ScimJpaEntityProvider();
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
 @Test public void existingResourcesUpgradeWithOffboardingIdleAndSqlServerUsesABitDefault()throws Exception{
  var location=new ScimJpaEntityProvider().getChangelogLocation();
  var resources=new liquibase.resource.ClassLoaderResourceAccessor();
  liquibase.Scope.child(Map.of(liquibase.Scope.Attr.logService.name(),new liquibase.logging.core.JavaLogService()),()->{
   try(var jdbc=java.sql.DriverManager.getConnection("jdbc:h2:mem:upgrade"+System.nanoTime())){
    var db=new liquibase.database.core.H2Database();db.setConnection(new liquibase.database.jvm.JdbcConnection(jdbc));
    try(var migration=new liquibase.Liquibase(location,resources,db);var sql=jdbc.createStatement()){
     migration.update(1,new liquibase.Contexts(),new liquibase.LabelExpression());
     sql.executeUpdate("insert into IDP_PROVISION_RESOURCE(ID,REALM_ID,CONNECTION_ID,KIND,NATIVE_ID,EXTERNAL_ID_HASH,CREATED_BY_CONNECTOR,MEMBERSHIP_OWNED) values ('user','realm','conn','USER','native','hash',true,true)");
     migration.update(new liquibase.Contexts(),new liquibase.LabelExpression());
     try(var rows=sql.executeQuery("select ACTIVE, OFFBOARDING from IDP_PROVISION_RESOURCE where ID='user'")){
      assertTrue(rows.next());assertTrue(rows.getBoolean(1));assertFalse(rows.getBoolean(2));assertFalse(rows.wasNull());
     }
    }
   }
   var mssql=new liquibase.database.core.MSSQLDatabase();
   mssql.setConnection(new liquibase.database.OfflineConnection("offline:mssql?version=16",resources));
   var changelog=liquibase.parser.ChangeLogParserFactory.getInstance().getParser(location,resources)
           .parse(location,new liquibase.changelog.ChangeLogParameters(mssql),resources);
   // Liquibase 4.33's parsed checksum for scim-provisioning-v0 from a815ca7.
   assertEquals("9:415472834b80457fff53bd651fca53e7",changelog.getChangeSets().get(0)
           .generateCheckSum(liquibase.ChecksumVersion.V9).toString());
   var additions=changelog.getChangeSets().stream().flatMap(set->set.getChanges().stream())
           .filter(liquibase.change.core.AddColumnChange.class::isInstance).toList();
   assertEquals(1,additions.size());
   String ddl=liquibase.sqlgenerator.SqlGeneratorFactory.getInstance().generateSql(additions.get(0).generateStatements(mssql)[0],mssql)[0].toSql().toUpperCase(Locale.ROOT);
   assertTrue(ddl,ddl.contains("OFFBOARDING BIT"));assertTrue(ddl,ddl.matches(".*DEFAULT \\(?0\\)?.*"));assertTrue(ddl,ddl.contains("NOT NULL"));
  });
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
