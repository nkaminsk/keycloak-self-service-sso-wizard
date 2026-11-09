package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import org.keycloak.models.Model;
/** Request-local staging model. Native schema/PATCH setters never receive a persistent native user. */
public final class ScimProjection implements Model {
    final String id; final Map<String,Object> values=new HashMap<>(); long version;
    public ScimProjection(String id) {this.id=id;values.put("projection_id",id);}
    @Override public String getId(){return id;}
    public void put(String name,Object value){if(value==null)values.remove(name);else values.put(name,value);}
    String string(String name){Object value=values.get(name);return value==null?null:value.toString();}
    String etag(){try{byte[] bytes=org.keycloak.util.JsonSerialization.writeValueAsBytes(new TreeMap<>(values));String digest=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));return "W/\""+version+"-"+digest+"\"";}catch(java.io.IOException|java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}}
    boolean active(){return Boolean.parseBoolean(String.valueOf(values.getOrDefault("projection_active",true)));}
}
