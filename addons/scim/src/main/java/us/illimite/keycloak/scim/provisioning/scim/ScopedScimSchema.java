package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import org.keycloak.scim.resource.*;
import org.keycloak.scim.resource.user.*;
import org.keycloak.scim.resource.group.*;
import org.keycloak.scim.resource.schema.*;
import org.keycloak.scim.resource.schema.attribute.Attribute;
import org.keycloak.scim.resource.schema.path.Path;
import org.keycloak.models.ModelValidationException;
import org.keycloak.common.util.TriConsumer;
import com.fasterxml.jackson.databind.JsonNode;

/** Narrow native schema: supported profile fields only; synthetic projection aliases also drive filters. */
public final class ScopedScimSchema<R extends ResourceTypeRepresentation> extends AbstractModelSchema<ScimProjection,R> {
    private final Class<R> type;
    public ScopedScimSchema(Class<R> type){super(Scim.getCoreSchema(type));this.type=type;}
    public String getName(){return type.getSimpleName();}
    public String getDescription(){return "Connection-owned organization "+getName();}
    @Override public void populate(ScimProjection model,R resource) {
        super.populate(model,resource);
        // The native schema's generic JSON value reader trims string attributes. Directory identifiers
        // are opaque, including whitespace, and must round-trip through create, replacement and filtering.
        if(resource.getExternalId()!=null)model.put("projection_externalId",resource.getExternalId());
    }
    protected Set<String> getModelAttributeNames(){return Set.of();}
    protected String getAttributeSchemaName(String name){return name;}
    protected Object getAttributeValue(ScimProjection model,String name){return model.values.get(name);}
    protected Map<String,Attribute<ScimProjection,R>> getAttributeMappers(){
        Map<String,Attribute<ScimProjection,R>> result=new LinkedHashMap<>();
        add(result,Attribute.<ScimProjection,R>simple("id").caseExact().immutable().returned(Attribute.RETURNED_ALWAYS).modelAttributeResolver(a->"projection_id").withModelSetter(ScimProjection::put).build());
        add(result,Attribute.<ScimProjection,R>simple("externalId").caseExact().modelAttributeResolver(a->"projection_externalId").withModelSetter(ScimProjection::put).build());
        if(type==User.class){
            add(result,Attribute.<ScimProjection,R>simple("userName").required().withModelSetter(ScimProjection::put).build());
            add(result,Attribute.<ScimProjection,R>simple("active").bool().modelAttributeResolver(a->"projection_active").withModelSetter((m,n,v)->m.put(n,v==null?null:Boolean.parseBoolean(v.toString())),(java.util.function.BiConsumer<R,Boolean>)(r,v)->((User)r).setActive(v)).build());
            add(result,Attribute.<ScimProjection,R>complex("name",Name.class).withAttribute("givenName",ScimProjection::put).withAttribute("familyName",ScimProjection::put).build());
            add(result,Attribute.<ScimProjection,R>complex("emails",Email.class).multivalued()
                .withModelSetter((TriConsumer<ScimProjection,String,Set<Email>>)(m,n,v)->{if(v.size()>1)throw new ModelValidationException("Only one email is supported");m.put(n,new ArrayList<>(v));},(java.util.function.BiConsumer<R,List<Email>>)(r,v)->((User)r).setEmails(v))
                .withModelRemover((ScimProjection m,String n,Set<Email> matches)->{
                    if(matches==null||matches.isEmpty())m.put(n,null);
                    else if(m.values.get(n) instanceof List<?> current && current.stream().map(Email.class::cast)
                            .anyMatch(email->matches.stream().anyMatch(match->email.getValue()!=null
                                    &&email.getValue().equalsIgnoreCase(match.getValue()))))m.put(n,null);
                }).build());
        }else{
            add(result,Attribute.<ScimProjection,R>simple("displayName").required().withModelSetter(ScimProjection::put).build());
            add(result,Attribute.<ScimProjection,R>complex("members",Member.class).multivalued().caseExact()
                .withModelSetter((TriConsumer<ScimProjection,String,Set<Member>>)(m,n,v)->m.put(n,new ArrayList<>(v)),(java.util.function.BiConsumer<R,List<Member>>)(r,v)->((Group)r).setMembers(v))
                .withModelAdder((ScimProjection m,String n,Set<Member> v)->{List<Member> all=members(m);for(Member member:v){all.removeIf(x->Objects.equals(x.getValue(),member.getValue()));all.add(member);}m.put(n,all);})
                .withModelRemover((ScimProjection m,String n,Set<Member> v)->{List<Member> all=members(m);if(v==null||v.isEmpty())all.clear();else all.removeIf(x->v.stream().anyMatch(y->Objects.equals(x.getValue(),y.getValue())));m.put(n,all);}).build());
        }
        return result;
    }
    private void add(Map<String,Attribute<ScimProjection,R>> result,List<Attribute<ScimProjection,R>> attrs){for(var a:attrs)result.put(a.getName(),a);}
    @SuppressWarnings("unchecked") static List<Member> members(ScimProjection m){return new ArrayList<>((List<Member>)m.values.getOrDefault("members",List.of()));}
    @Override public void add(ScimProjection model,String path,JsonNode value){path=normalize(path);check(path,value);super.add(model,path,value);}
    @Override public void remove(R resource,ScimProjection model,String path){path=normalize(path);check(path,null);super.remove(resource,model,path);}
    @Override public void replace(R resource,ScimProjection model,String path,JsonNode value){
        path=normalize(path);
        if(type==Group.class && (path==null||getId().equals(path))){
            check(path,value);
            value.properties().forEach(field->super.replace(resource,model,field.getKey(),field.getValue()));
        } else super.replace(resource,model,path,value);
    }
    private String normalize(String path){return path!=null&&path.regionMatches(true,0,getId()+":",0,getId().length()+1)?path.substring(getId().length()+1):path;}
    @Override public Attribute<ScimProjection,R> getAttributeByPath(String path){return super.getAttributeByPath(normalize(path));}
    @Override public void validate(R resource){
        if(resource.getSchemas().stream().anyMatch(s->!getId().equals(s)))throw new ModelValidationException("Unsupported schema extension");
        var node=org.keycloak.util.JsonSerialization.mapper.valueToTree(resource);
        if(type==User.class&&((User)resource).getName()!=null&&node.path("name").isObject()) {
            // Native Name.getFormatted() derives a serialization property even when the client omitted it.
            // Validate only that derived value; supplied unrelated name fields must still fail closed.
            Name supplied=((User)resource).getName();Name derived=new Name();
            derived.setGivenName(supplied.getGivenName());derived.setFamilyName(supplied.getFamilyName());
            if(Objects.equals(supplied.getFormatted(),derived.getFormatted()))
                ((com.fasterxml.jackson.databind.node.ObjectNode)node.path("name")).remove("formatted");
        }
        node.properties().forEach(e->{if(!Set.of("schemas","id","meta").contains(e.getKey())&&!e.getValue().isNull())check(e.getKey(),e.getValue());});
    }
    private void check(String raw,JsonNode value){
        String path=new Path(this,raw).getPath();
        if(path.equals(getId())){
            if(value==null||!value.isObject())throw new ModelValidationException("Expected an attribute object");
            value.properties().forEach(e->check(e.getKey(),e.getValue()));return;
        }
        if(path.equals("name")&&type==User.class&&value!=null&&value.isObject()){
            value.properties().forEach(e->check("name."+e.getKey(),e.getValue()));return;
        }
        var attribute=getAttributeByPath(path);
        if(attribute==null)throw new ModelValidationException("Unsupported SCIM attribute");
        if(raw!=null&&raw.contains("[")){
            int end=raw.lastIndexOf(']');if(end<0||(!raw.substring(end+1).isEmpty()&&!raw.substring(end+1).equals(".value"))||!attribute.isMultivalued())throw new ModelValidationException("Invalid value path");
            new Path(this,raw).getValue(attribute);
        }
        if(attribute.isBoolean()&&value!=null&&!value.isNull()&&!value.isBoolean())throw new ModelValidationException("Expected a boolean value");
        if(path.equals("id"))throw new org.keycloak.scim.resource.spi.ScimMutabilityException("id is immutable");
    }
}
