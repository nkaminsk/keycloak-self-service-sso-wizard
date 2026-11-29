package us.illimite.keycloak.scim.providers.scim;

import static org.junit.Assert.*;

import org.junit.Test;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.group.Group;
import org.keycloak.scim.resource.Scim;
import org.keycloak.util.JsonSerialization;
import java.util.*;

import us.illimite.keycloak.scim.repositories.directory.ScimProjection;

public class ScopedScimSchemaTest {
    @Test public void unsupportedPutAttributesFailRatherThanSilentlyDisappear() throws Exception {
        var schema=new ScopedScimSchema<User>(User.class);
        var user=JsonSerialization.mapper.readValue("{\"userName\":\"alice\",\"password\":\"secret\"}",User.class);
        assertThrows(RuntimeException.class,()->schema.validate(user));
    }
    @Test public void malformedOrScalarValuePathsCannotBeIgnored() throws Exception {var schema=new ScopedScimSchema<User>(User.class);var model=new ScimProjection("u");assertThrows(RuntimeException.class,()->schema.add(model,"active[value eq \"x\"]garbage",JsonSerialization.mapper.readTree("false")));assertThrows(RuntimeException.class,()->schema.add(model,"active[value eq \"x\"]",JsonSerialization.mapper.readTree("false")));}
    @Test public void projectedIdentityHasSyntheticFilterNames() {
        var schema=new ScopedScimSchema<User>(User.class);
        assertEquals("projection_id",schema.getAttributeByPath("id").getModelAttributeName());
        assertEquals("projection_externalId",schema.getAttributeByPath("externalId").getModelAttributeName());
        assertEquals("projection_active",schema.getAttributeByPath("active").getModelAttributeName());
    }
    @Test public void nativeQualifiedAndPathlessPatchChangeOnlyDetachedProjection() throws Exception {
        var schema=new ScopedScimSchema<User>(User.class);
        var model=new ScimProjection("opaque"); model.put("projection_active",true);
        schema.add(model,Scim.getCoreSchema(User.class)+":active",JsonSerialization.mapper.readTree("false"));
        assertEquals(false,model.value("projection_active"));
        schema.add(model,null,JsonSerialization.mapper.readTree("{\"active\":true,\"userName\":\"new\"}"));
        assertEquals(true,model.value("projection_active"));
        assertEquals("new",model.value("userName"));
    }
    @Test public void nativeProjectionHonorsExclusionsAndAlwaysReturnsOpaqueId() {
        var schema=new ScopedScimSchema<User>(User.class);
        var model=new ScimProjection("opaque");model.put("userName","alice");model.put("projection_externalId","source-1");model.put("projection_active",false);
        var result=new User();schema.populate(result,model,List.of(),List.of("externalId"));
        assertEquals("opaque",result.getId());assertNull(result.getExternalId());assertEquals(Boolean.FALSE,result.getActive());
    }
    @Test public void groupMembersUseNativeValuePathRemoval() throws Exception {
        var schema=new ScopedScimSchema<Group>(Group.class);var model=new ScimProjection("g");
        schema.add(model,"members",JsonSerialization.mapper.readTree("[{\"value\":\"a\"},{\"value\":\"b\"}]"));
        schema.remove(new Group(),model,"members[value eq \"a\"]");
        var result=new Group();schema.populate(result,model);assertEquals(1,result.getMembers().size());assertEquals("b",result.getMembers().get(0).getValue());
    }
    @Test public void unknownAndCredentialPathsAreRejected() throws Exception {
        var schema=new ScopedScimSchema<User>(User.class);var model=new ScimProjection("u");
        for(String path:List.of("password","roles","groups","enterpriseUser.employeeNumber")) {
            assertThrows(RuntimeException.class,()->schema.add(model,path,JsonSerialization.mapper.readTree("\"x\"")));
        }
    }
}
