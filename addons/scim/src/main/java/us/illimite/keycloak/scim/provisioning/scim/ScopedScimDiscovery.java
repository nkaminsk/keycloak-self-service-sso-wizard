package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import org.keycloak.scim.resource.*;
import org.keycloak.scim.resource.config.ServiceProviderConfig;
import org.keycloak.scim.resource.config.ServiceProviderConfig.*;
import org.keycloak.scim.resource.resourcetype.ResourceType;
import org.keycloak.scim.resource.schema.Schema;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.group.Group;
/** Discovery exposes only this adapter's supported schema and capabilities. No global QUERY authority. */
public final class ScopedScimDiscovery {
    private ScopedScimDiscovery(){}
    public static ServiceProviderConfig config(){var config=new ServiceProviderConfig();config.setPatch(Supported.TRUE);config.setBulk(new BulkSupport());config.setSort(Supported.FALSE);config.setChangePassword(Supported.FALSE);config.setEtag(Supported.TRUE);var filter=new FilterSupport();filter.setSupported(true);filter.setMaxResults(100);config.setFilter(filter);var bearer=new AuthenticationScheme();bearer.setType("oauthbearertoken");bearer.setName("Scoped bearer authentication");bearer.setDescription("OAuth service-account access token or issued p1 compatibility bearer");config.setAuthenticationSchemes(List.of(bearer));return config;}
    public static List<ResourceType> types(boolean users,boolean groups){List<ResourceType> list=new ArrayList<>();if(users)list.add(type(User.class,"Users"));if(groups)list.add(type(Group.class,"Groups"));return list;}
    private static ResourceType type(Class<? extends ResourceTypeRepresentation> type,String endpoint){var result=new ResourceType();result.setId(type.getSimpleName());result.setName(type.getSimpleName());result.setEndpoint("/"+endpoint);result.setSchema(Scim.getCoreSchema(type));result.setSchemaExtensions(List.of());return result;}
    public static List<Schema> schemas(boolean users,boolean groups){List<Schema> list=new ArrayList<>();if(users)list.add(schema(User.class));if(groups)list.add(schema(Group.class));return list;}
    private static <R extends ResourceTypeRepresentation> Schema schema(Class<R> type){var nativeSchema=new ScopedScimSchema<>(type);var result=new Schema();result.setId(nativeSchema.getId());result.setName(nativeSchema.getName());result.setDescription(nativeSchema.getDescription());Map<String,Schema.Attribute> attributes=new LinkedHashMap<>();for(var attribute:nativeSchema.getAttributes().values()){
        var item=new Schema.Attribute();String name=attribute.getName();item.setName(attribute.getSimpleName());item.setType(attribute.getType());item.setMultiValued(attribute.isMultivalued());item.setRequired(attribute.isRequired());item.setCaseExact(attribute.isCaseExact());item.setMutability(name.equals("id")?"readOnly":name.equals("externalId")?"immutable":"readWrite");item.setReturned(attribute.getReturned());item.setUniqueness(attribute.getUniqueness());
        if(name.startsWith("name.")){var root=attributes.computeIfAbsent("name",key->{var parent=new Schema.Attribute();parent.setName("name");parent.setType("complex");parent.setMultiValued(false);parent.setSubAttributes(new ArrayList<>());return parent;});item.setName(name.substring(5));root.getSubAttributes().add(item);}else attributes.put(name,item);
        if(name.equals("members")||name.equals("emails")){var value=new Schema.Attribute();value.setName("value");value.setType("string");value.setRequired(true);value.setCaseExact(name.equals("members"));item.setSubAttributes(List.of(value));}
    }result.setAttributes(new ArrayList<>(attributes.values()));return result;}
}
