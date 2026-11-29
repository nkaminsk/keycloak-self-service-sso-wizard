package us.illimite.keycloak.scim.providers.scim;

import static org.junit.Assert.*;

import org.keycloak.scim.resource.spi.ScimResourceTypeProvider;
import org.junit.Test;
import org.keycloak.scim.protocol.request.PatchRequest.PatchOperation;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.spi.SearchOptions;
import org.keycloak.util.JsonSerialization;
import java.util.*;

import us.illimite.keycloak.scim.repositories.directory.ScimProjection;
import us.illimite.keycloak.scim.repositories.directory.ScopedScimBackend;

public class ScopedScimProviderTest {
    @Test public void nativePatchIsStagedAndPersistedOnce() throws Exception {
        var backend=new Memory();var provider=new ScopedScimProvider<User>(null,User.class,backend);
        var operation=new PatchOperation();operation.setOp("replace");operation.setPath("active");operation.setValue(JsonSerialization.mapper.readTree("false"));
        provider.patch(provider.get("u"),List.of(operation));assertEquals(1,backend.writes);assertFalse(provider.get("u").getActive());
    }
    @Test public void missingAndForeignIdsBothReturnNull(){var provider=new ScopedScimProvider<User>(null,User.class,new Memory());assertNull(provider.get("foreign"));assertNull(provider.get("missing"));}
    @Test public void countZeroAndOffsetPastEndKeepTruthfulCount(){var provider=new ScopedScimProvider<User>(null,User.class,new Memory());var options=SearchOptions.builder().withCount(0).withStartIndex(99).build();assertEquals(0,provider.getAll(options).count());assertEquals(Long.valueOf(1),provider.count(options,0));}
    @Test public void operationLimitAndInvalidPathDoNotPersist() throws Exception {var backend=new Memory();var provider=new ScopedScimProvider<User>(null,User.class,backend);var op=new PatchOperation();op.setOp("add");op.setPath("roles");op.setValue(JsonSerialization.mapper.readTree("[]"));assertThrows(RuntimeException.class,()->provider.patch(provider.get("u"),List.of(op)));assertEquals(0,backend.writes);assertThrows(RuntimeException.class,()->provider.patch(provider.get("u"),Collections.nCopies(101,op)));assertEquals(0,backend.writes);}
    @Test public void externalAdminChangeInvalidatesRepresentationEtag(){var backend=new Memory();var provider=new ScopedScimProvider<User>(null,User.class,backend);String before=provider.get("u").getMeta().getVersion();backend.model.put("projection_active",false);assertNotEquals(before,provider.get("u").getMeta().getVersion());}
    static class Memory implements ScopedScimBackend {
        ScimProjection model=new ScimProjection("u");int writes;
        Memory(){model.put("userName","alice");model.put("projection_active",true);}
        public ScimProjection get(String kind,String id){return id.equals("u")?model:null;}
        public Page query(String kind,SearchOptions options,ScimResourceTypeProvider<?> provider){return new Page(ScopedScimBackend.offset(options)>0 || ScopedScimBackend.limit(options)==0?List.of():List.of(model),1);}
        public ScimProjection create(String kind,ScimProjection value){writes++;return model=value;}
        public ScimProjection update(String kind,ScimProjection value){writes++;return model=value;}
        public void delete(String kind,ScimProjection value){writes++;}
        public void authorize(String kind,boolean write){}
    }
}
