package us.illimite.keycloak.scim.repositories.directory;

import java.util.*;
import org.keycloak.models.Model;
import org.keycloak.scim.resource.group.Member;

/** Request-local staging model. Native schema/PATCH setters never receive a persistent native user. */
public final class ScimProjection implements Model {
    final String id; final Map<String,Object> values=new HashMap<>(); long version;
    public ScimProjection(String id) {this.id=id;values.put("projection_id",id);}
    @Override public String getId(){return id;}
    public void put(String name,Object value){if(value==null)values.remove(name);else values.put(name,value);}
    String string(String name){Object value=values.get(name);return value==null?null:value.toString();}
    public String etag(){try{byte[] bytes=org.keycloak.util.JsonSerialization.writeValueAsBytes(new TreeMap<>(values));String digest=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));return "W/\""+version+"-"+digest+"\"";}catch(java.io.IOException|java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}}
    boolean active(){return Boolean.parseBoolean(String.valueOf(values.getOrDefault("projection_active",true)));}

    public Object value(String name) {
        return values.get(name);
    }

    public List<Member> members() {
        @SuppressWarnings("unchecked")
        var members = (List<Member>) values.getOrDefault("members", List.of());
        return new ArrayList<>(members);
    }

    public long version() {
        return version;
    }

    public void setVersion(long version) {
        this.version = version;
    }

    public void copyValues(ScimProjection other) {
        values.putAll(other.values);
    }
}
