package us.illimite.keycloak.idpsetup.services.profiles;

import java.util.*;
import java.util.function.*;
import org.keycloak.Config;
import org.keycloak.models.*;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.userprofile.UserProfileProvider;

import us.illimite.keycloak.idpsetup.models.api.SetupAssetView;
import us.illimite.keycloak.idpsetup.models.api.SetupProfileSummary;
import us.illimite.keycloak.idpsetup.models.api.SetupProfileView;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.api.SetupProfileSettings;
import us.illimite.keycloak.idpsetup.models.db.SetupBrandAssetEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileEntity;
import us.illimite.keycloak.idpsetup.models.db.SetupProfileRevisionEntity;
import us.illimite.keycloak.idpsetup.models.profiles.CompletionUrl;
import us.illimite.keycloak.idpsetup.models.profiles.EffectiveSetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupBrandingPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.repositories.profiles.SetupProfileRepository;
import us.illimite.keycloak.idpsetup.repositories.profiles.SetupProfileStore;
import us.illimite.keycloak.idpsetup.security.CompletionUrlPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;

/** Profile authority and revisions only. Native identities and domain engines belong elsewhere. */
public final class SetupProfileService {
    public static final String COMPLETION_ORIGINS_ATTRIBUTE = "idpSetup.completionOrigins";
    public static final String DEFAULT_PROFILE_ATTRIBUTE = "idpSetup.defaultProfileId";
    public static final String DEFAULT_REVISION_ATTRIBUTE = "idpSetup.defaultProfileRevision";
    public static final String INSTANCE_COMPLETION_ORIGINS_ATTRIBUTE = "idpSetup.instanceCompletionOrigins";
    public static final String INSTANCE_DEFAULT_PROFILE_ATTRIBUTE = "idpSetup.instanceDefaultProfileId";
    public static final String INSTANCE_DEFAULT_REVISION_ATTRIBUTE = "idpSetup.instanceDefaultProfileRevision";
    public static final String SUPPORT_URL_ATTRIBUTE = "idpSetup.supportUrl";
    public static final String RETURN_URL_ATTRIBUTE = "idpSetup.returnUrl";
    public static final String INSTANCE_SUPPORT_URL_ATTRIBUTE = "idpSetup.instanceSupportUrl";
    public static final String INSTANCE_RETURN_URL_ATTRIBUTE = "idpSetup.instanceReturnUrl";
    private final String realmId;
    private final SetupProfileStore store;
    private final Supplier<Set<String>> nativeAttributes;
    private final Supplier<CompletionUrlPolicy> completionOrigins;
    private final Function<String, OrganizationModel> organizations;
    private final Supplier<ProfileReference> defaultProfile;
    private final LongSupplier clock;
    private RealmModel realm;
    private Supplier<RealmModel> instanceRegistry = () -> null;
    private boolean instanceManagement;
    private BooleanSupplier instanceAdmin = () -> false;

    public SetupProfileService(KeycloakSession session, RealmModel realm) {
        this(realm.getId(), new SetupProfileRepository(session), () -> nativeAttributeNames(session),
                () -> new CompletionUrlPolicy(effectiveOrigins(realm, nativeMaster(session)), false),
                id -> {
                    if (session.getContext().getRealm() == null || !realm.getId().equals(session.getContext().getRealm().getId())) throw new SetupLinkActor.AccessDeniedException("Realm scope denied");
                    if (!us.illimite.keycloak.idpsetup.security.OrganizationSupport.available(session)) return null;
                    OrganizationProvider provider = session.getProvider(OrganizationProvider.class);
                    try { return provider == null ? null : provider.getById(id); }
                    catch (ModelException e) { return null; }
                }, () -> defaultReference(realm), () -> System.currentTimeMillis() / 1000);
        this.realm = realm;
        this.instanceRegistry = () -> nativeMaster(session);
    }

    public SetupProfileService(KeycloakSession session, RealmModel realm, boolean instanceManagement, BooleanSupplier instanceAdmin) {
        this(session, realm);
        this.instanceManagement = instanceManagement;
        this.instanceAdmin = Objects.requireNonNull(instanceAdmin);
    }

    /** Explicit seams keep authority/persistence tests independent of a running Keycloak server. */
    public SetupProfileService(String realmId, SetupProfileStore store, Supplier<Set<String>> nativeAttributes,
            Supplier<CompletionUrlPolicy> completionOrigins, Function<String, OrganizationModel> organizations,
            Supplier<ProfileReference> defaultProfile, LongSupplier clock) {
        this.realmId = Objects.requireNonNull(realmId); this.store = Objects.requireNonNull(store);
        this.nativeAttributes = Objects.requireNonNull(nativeAttributes); this.completionOrigins = Objects.requireNonNull(completionOrigins);
        this.organizations = Objects.requireNonNull(organizations); this.defaultProfile = Objects.requireNonNull(defaultProfile);
        this.clock = Objects.requireNonNull(clock);
    }

    public SetupProfileView create(SetupLinkActor actor, String name, String policyJson) {
        requireOwner(actor);
        SetupPolicy.plain(name, 80);
        SetupPolicy policy = validatePublished(policyJson);
        long now = clock.getAsLong();
        SetupProfileEntity row = new SetupProfileEntity(UUID.randomUUID().toString(), realmId, name, now, instanceManagement);
        SetupProfileRevisionEntity revision = revision(row, policy, actor, now);
        store.insert(row, revision);
        return view(row, revision);
    }

    public SetupProfileView update(SetupLinkActor actor, String id, Long expectedVersion, String name, boolean enabled, String policyJson) {
        requireOwner(actor);
        if (expectedVersion == null || expectedVersion < 0) throw new StaleProfileException();
        SetupPolicy.plain(name, 80);
        // Validate everything before mutating a managed row; transaction rollback remains mandatory on storage failures.
        SetupPolicy policy = validatePublished(policyJson);
        SetupProfileEntity row = owned(id, true);
        if (row.getVersion() != expectedVersion) throw new StaleProfileException();
        if (row.getLatestRevision() == Integer.MAX_VALUE) throw SetupPolicy.invalid();
        long now = clock.getAsLong();
        row.advance(name, enabled, now);
        SetupProfileRevisionEntity revision = revision(row, policy, actor, now);
        store.append(row, revision);
        return view(row, revision);
    }

    public SetupProfileView getOwner(SetupLinkActor actor, String id) {
        requireOwner(actor);
        SetupProfileEntity row = instanceManagement ? owned(id, false) : required(id, false);
        if (row.isInstanceScope() && !instanceManagement && !row.isEnabled()) throw new ProfileNotFoundException();
        return view(row, requiredRevision(row, row.getLatestRevision()));
    }

    public List<SetupProfileSummary> list(SetupLinkActor actor, String organizationId, boolean includeDisabled, int first, int max) {
        return list(actor, organizationId, includeDisabled, first, max, null, null);
    }

    public List<SetupProfileSummary> list(SetupLinkActor actor, String organizationId, boolean includeDisabled,
            int first, int max, String search, String afterId) {
        requireScope(actor, organizationId);
        if (includeDisabled) actor.requirePlatformAdmin();
        if (first < 0 || first > 100000 || max < 1 || max > 100) throw SetupPolicy.invalid();
        if (search != null && (search.length() > 255 || search.chars().anyMatch(Character::isISOControl))) throw SetupPolicy.invalid();
        var after = afterId == null ? null : required(afterId, false);
        if (after != null && (!includeDisabled || after.isInstanceScope() && !instanceManagement) && !after.isEnabled())
            throw new ProfileNotFoundException();
        return store.catalogue(realmId, masterId(), instanceManagement, includeDisabled, first, max,
                search == null || search.isBlank() ? null : search.strip(), after).stream().map(row -> new SetupProfileSummary(
                row.getId(), row.getName(), row.isEnabled(), row.getLatestRevision(), row.getVersion(), scope(row))).toList();
    }

    /** Authorization is reevaluated on every preview and every issuance; discovery grants no authority. */
    public EffectiveSetupPolicy resolve(SetupLinkActor actor, String organizationId, String profileId, Integer revision,
            Set<SetupPolicy.Protocol> protocols, Integer ttlSeconds, Boolean requireTwoSuccessfulTests) {
        requireScope(actor, organizationId);
        return resolveAuthorized(profileId, revision, protocols, ttlSeconds, requireTwoSuccessfulTests, SetupLinkPurpose.CREATE);
    }

    /** Profiles are realm-owned; a shared link must authorize every native association before resolving one. */
    public EffectiveSetupPolicy resolveOrganizations(SetupLinkActor actor, Set<String> organizationIds,
            String profileId, Integer revision, Set<SetupPolicy.Protocol> protocols,
            Integer ttlSeconds, Boolean requireTwoSuccessfulTests) {
        return resolveOrganizations(actor, organizationIds, profileId, revision, protocols, ttlSeconds, requireTwoSuccessfulTests, SetupLinkPurpose.CREATE);
    }

    public EffectiveSetupPolicy resolveOrganizations(SetupLinkActor actor, Set<String> organizationIds,
            String profileId, Integer revision, Set<SetupPolicy.Protocol> protocols,
            Integer ttlSeconds, Boolean requireTwoSuccessfulTests, SetupLinkPurpose purpose) {
        if (organizationIds.isEmpty()) requireScope(actor, null);
        else organizationIds.forEach(id -> requireScope(actor, id));
        return resolveAuthorized(profileId, revision, protocols, ttlSeconds, requireTwoSuccessfulTests, purpose);
    }

    private EffectiveSetupPolicy resolveAuthorized(String profileId, Integer revision,
            Set<SetupPolicy.Protocol> protocols, Integer ttlSeconds, Boolean requireTwoSuccessfulTests, SetupLinkPurpose purpose) {
        if (profileId == null && revision != null) throw SetupPolicy.invalid();
        ProfileReference reference = profileId == null ? effectiveDefault() : new ProfileReference(profileId, revision);
        SetupPolicy policy;
        String resolvedId = null;
        int resolvedRevision = 1;
        if (reference == null) {
            policy = SetupPolicy.generic();
        } else {
            SetupProfileEntity row = required(reference.profileId(), false);
            if (!row.isEnabled()) throw new ProfileNotFoundException();
            // Inherited/shared defaults follow the selected shell; explicit stale choices still fail.
            Integer selectedRevision = profileId == null && row.isInstanceScope() ? null : reference.revision();
            if (selectedRevision != null && selectedRevision != row.getLatestRevision()) throw new ProfileNotFoundException();
            resolvedId = row.getId();
            resolvedRevision = selectedRevision == null ? row.getLatestRevision() : selectedRevision;
            var frozen = requiredRevision(row, resolvedRevision);
            policy = SetupPolicy.parse(frozen.getPolicyJson());
            if (!policy.hash().equals(frozen.getPolicyHash())) throw new IllegalStateException("Profile integrity check failed");
        }
        requireSupportedPolicy(policy);
        if (purpose == SetupLinkPurpose.ROTATE_CREDENTIALS && profileId == null && reference != null
                && protocols != null && protocols.size() == 1) {
            SetupPolicy.Protocol targetProtocol = protocols.iterator().next();
            if (!policy.allowedProviderIds().contains("generic-" + targetProtocol.name())) {
                policy = policy.forCredentialRotation(targetProtocol);
                resolvedId = null;
                resolvedRevision = 1;
            }
        }
        policy = policy.withCompletionDefaults(completionDefaults());
        validateAssets(policy);
        // Removed global origins suppress public navigation; publication/issuance never introduces new origins.
        validateCompletion(policy);
        int ttl = ttlSeconds == null ? policy.defaultTtlSeconds() : ttlSeconds;
        boolean tests = requireTwoSuccessfulTests == null ? policy.requireTwoSuccessfulTests() : requireTwoSuccessfulTests;
        SetupPolicy effective = protocols == null && ttlSeconds == null && requireTwoSuccessfulTests == null
                ? policy : policy.narrow(protocols == null ? policy.allowedProtocols() : protocols, ttl, tests);
        if (purpose == null || purpose == SetupLinkPurpose.CREATE)
            effective = RealmMappingFields.apply(effective, RealmMappingFields.configured(realm), nativeAttributes.get());
        if (purpose != SetupLinkPurpose.PROVISION)
            effective.validateTargets(nativeAttributes.get(), resolvedId != null);
        return EffectiveSetupPolicy.of(resolvedId, resolvedRevision, effective, ttl);
    }

    public SetupAssetView uploadAsset(SetupLinkActor actor, byte[] bytes) {
        requireOwner(actor);
        var raster = SetupBrandingPolicy.decode(bytes);
        var asset = new SetupBrandAssetEntity(UUID.randomUUID().toString(), realmId, raster, actor.userId(), clock.getAsLong(), instanceManagement);
        store.asset(asset);
        return new SetupAssetView(asset.getId(), asset.getMimeType(), asset.getWidth(), asset.getHeight(), asset.getHash());
    }

    /** Public content lookup: only reencoded image bytes; realm predicate remains mandatory. */
    public SetupBrandingPolicy.Raster publicAsset(String id) {
        if (id == null || !id.matches("[a-f0-9-]{36}")) throw new ProfileNotFoundException();
        SetupBrandAssetEntity asset = availableAsset(id);
        if (asset == null) throw new ProfileNotFoundException();
        return new SetupBrandingPolicy.Raster(asset.getBytes(), asset.getMimeType(), asset.getWidth(), asset.getHeight(), asset.getHash());
    }

    public void setSettings(SetupLinkActor actor, Set<String> origins, String profileId, Integer revision,
            boolean supportPresent, String supportUrl, boolean returnPresent, String returnUrl) {
        setSettings(actor, origins, profileId, revision, supportPresent, supportUrl, returnPresent, returnUrl, null);
    }

    public void setSettings(SetupLinkActor actor, Set<String> origins, String profileId, Integer revision,
            boolean supportPresent, String supportUrl, boolean returnPresent, String returnUrl, Set<String> approvedMappingFields) {
        requireOwner(actor);
        if (instanceManagement && approvedMappingFields != null) throw SetupPolicy.invalid();
        var approved = approvedMappingFields == null ? RealmMappingFields.configured(realm)
                : RealmMappingFields.validate(approvedMappingFields, nativeAttributes.get());
        if (origins == null || origins.size() > 32) throw SetupPolicy.invalid();
        new CompletionUrlPolicy(origins, false);
        var nativeRealm = requireNativeRealm();
        var previous = configuredCompletion(nativeRealm, instanceManagement);
        var proposed = new SetupPolicy.Completion(supportPresent ? supportUrl : previous.supportUrl(),
                returnPresent ? returnUrl : previous.returnUrl());
        var trusted = new TreeSet<>(origins);
        addCompletionOrigins(trusted, proposed);
        if (!instanceManagement && instanceRegistry.get() != null) {
            trusted.addAll(instanceOrigins(instanceRegistry.get()));
        }
        var selected = validateDefault(profileId, revision, new CompletionUrlPolicy(trusted, false), approved);
        // No managed attributes change until all URL, origin and profile validation has succeeded.
        nativeRealm.setAttribute(instanceManagement ? INSTANCE_COMPLETION_ORIGINS_ATTRIBUTE : COMPLETION_ORIGINS_ATTRIBUTE,
                String.join("\n", new TreeSet<>(origins)));
        writeDefault(nativeRealm, selected);
        writeUrl(nativeRealm, instanceManagement ? INSTANCE_SUPPORT_URL_ATTRIBUTE : SUPPORT_URL_ATTRIBUTE, proposed.supportUrl());
        writeUrl(nativeRealm, instanceManagement ? INSTANCE_RETURN_URL_ATTRIBUTE : RETURN_URL_ATTRIBUTE, proposed.returnUrl());
        if (!instanceManagement && approvedMappingFields != null)
            nativeRealm.setAttribute(RealmMappingFields.ATTRIBUTE, String.join("\n", approved));
    }

    public void setCompletionOrigins(SetupLinkActor actor, Set<String> origins) {
        requireOwner(actor);
        if (origins == null || origins.size() > 32) throw SetupPolicy.invalid();
        new CompletionUrlPolicy(origins, false);
        requireNativeRealm().setAttribute(instanceManagement ? INSTANCE_COMPLETION_ORIGINS_ATTRIBUTE : COMPLETION_ORIGINS_ATTRIBUTE,
                String.join("\n", new TreeSet<>(origins)));
    }

    public void setMappingFields(SetupLinkActor actor, Set<String> fields) {
        requireOwner(actor);
        if (instanceManagement) throw SetupPolicy.invalid();
        var approved = RealmMappingFields.validate(fields, nativeAttributes.get());
        requireNativeRealm().setAttribute(RealmMappingFields.ATTRIBUTE, String.join("\n", approved));
    }

    public SetupProfileSettings settings(SetupLinkActor actor) {
        requireOwner(actor);
        RealmModel nativeRealm = requireNativeRealm();
        var configured = configuredOrigins(nativeRealm, instanceManagement ? INSTANCE_COMPLETION_ORIGINS_ATTRIBUTE : COMPLETION_ORIGINS_ATTRIBUTE);
        var reference = defaultReference(nativeRealm, instanceManagement);
        SetupProfileEntity inherited = null;
        if (!instanceManagement) {
            var registry = instanceRegistry.get();
            var instanceDefault = registry == null ? null : defaultReference(registry, true);
            if (instanceDefault != null) {
                inherited = store.find(registry.getId(), instanceDefault.profileId(), false);
                if (inherited != null && !inherited.isInstanceScope()) inherited = null;
            }
        }
        Integer configuredRevision = reference == null ? null : reference.revision();
        if (reference != null) {
            var row = store.find(realmId, reference.profileId(), false);
            if (row == null && !instanceManagement && masterId() != null) row = store.find(masterId(), reference.profileId(), false);
            if (row != null && row.isInstanceScope()) configuredRevision = row.getLatestRevision();
        }
        return new SetupProfileSettings(configured, reference == null ? null : reference.profileId(), configuredRevision,
                instanceManagement ? instanceOrigins(nativeRealm) : effectiveOrigins(nativeRealm, instanceRegistry.get()),
                inherited == null ? null : inherited.getId(), inherited == null ? null : inherited.getLatestRevision(),
                inherited == null ? null : inherited.getName(),
                configuredCompletion(nativeRealm, instanceManagement).supportUrl(),
                configuredCompletion(nativeRealm, instanceManagement).returnUrl(),
                inheritedCompletion().supportUrl(), inheritedCompletion().returnUrl(),
                instanceManagement ? null : RealmMappingFields.configured(nativeRealm),
                instanceManagement ? null : RealmMappingFields.available(nativeAttributes.get()));
    }

    public void setDefault(SetupLinkActor actor, String profileId, Integer revision) {
        requireOwner(actor);
        writeDefault(requireNativeRealm(), validateDefault(profileId, revision, null));
    }

    private SetupProfileEntity validateDefault(String profileId, Integer revision, CompletionUrlPolicy prospectiveOrigins) {
        return validateDefault(profileId, revision, prospectiveOrigins, RealmMappingFields.configured(realm));
    }

    private SetupProfileEntity validateDefault(String profileId, Integer revision, CompletionUrlPolicy prospectiveOrigins, Set<String> approved) {
        if (profileId == null) {
            if (revision != null) throw SetupPolicy.invalid();
            return null;
        }
        var row = instanceManagement ? owned(profileId, false) : required(profileId, false);
        if (!row.isEnabled() || revision != null && revision != row.getLatestRevision()) throw new ProfileNotFoundException();
        if (!instanceManagement) {
            var frozen = requiredRevision(row, row.getLatestRevision());
            var policy = SetupPolicy.parse(frozen.getPolicyJson());
            if (!policy.hash().equals(frozen.getPolicyHash())) throw new IllegalStateException("Profile integrity check failed");
            RealmMappingFields.apply(policy, approved, nativeAttributes.get()).validateTargets(nativeAttributes.get(), true);
            validateAssets(policy);
            validateCompletion(policy, prospectiveOrigins);
        }
        return row;
    }

    private void writeDefault(RealmModel nativeRealm, SetupProfileEntity row) {
        String idAttribute = instanceManagement ? INSTANCE_DEFAULT_PROFILE_ATTRIBUTE : DEFAULT_PROFILE_ATTRIBUTE;
        String revisionAttribute = instanceManagement ? INSTANCE_DEFAULT_REVISION_ATTRIBUTE : DEFAULT_REVISION_ATTRIBUTE;
        if (row == null) {
            nativeRealm.removeAttribute(idAttribute); nativeRealm.removeAttribute(revisionAttribute);
            return;
        }
        nativeRealm.setAttribute(idAttribute, row.getId());
        nativeRealm.setAttribute(revisionAttribute, Integer.toString(row.getLatestRevision()));
    }

    /** Revalidate native targets at submit/activation, including profiles whose shell was later disabled. */
    public void validateSnapshot(SetupPolicy snapshot, boolean explicitOwnerProfile) {
        snapshot.validateTargets(nativeAttributes.get(), explicitOwnerProfile);
        validateAssets(snapshot);
    }

    /** Owner origin removal suppresses navigation for already-issued snapshots. */
    public SetupPolicy.Completion safeCompletion(SetupPolicy snapshot) {
        var origins = completionPolicy();
        var completion = snapshot.completion();
        return new SetupPolicy.Completion(origins.permits(completion.supportUrl()) ? completion.supportUrl() : null,
                origins.permits(completion.returnUrl()) ? completion.returnUrl() : null);
    }

    private static void requireSupportedPolicy(SetupPolicy policy) {
        if (policy.allowedOidcAuthMethods().contains(SetupPolicy.OidcAuthMethod.private_key_jwt))
            throw new IllegalArgumentException("Private-key JWT is retired; publish secret-based OIDC rules");
        if (policy.domains().verificationRequired() || policy.domains().routingPublicationAllowed())
            throw new IllegalArgumentException("Retired domain rules require a new profile revision without DNS requirements");
    }

    private SetupPolicy validatePublished(String json) {
        SetupPolicy policy = SetupPolicy.parse(json);
        if (policy.schemaVersion() != 1 || !policy.additionalMappings().isEmpty()) throw SetupPolicy.invalid();
        requireSupportedPolicy(policy);
        if (!instanceManagement) policy.validateTargets(nativeAttributes.get(), true);
        validateAssets(policy); validateCompletion(policy);
        return policy;
    }
    private void validateCompletion(SetupPolicy policy) {
        validateCompletion(policy, null);
    }
    private void validateCompletion(SetupPolicy policy, CompletionUrlPolicy prospectiveOrigins) {
        if (policy.completion().supportUrl() == null && policy.completion().returnUrl() == null) return;
        CompletionUrlPolicy origins = prospectiveOrigins == null ? completionPolicy() : prospectiveOrigins;
        if (policy.completion().supportUrl() != null) origins.validate(policy.completion().supportUrl());
        if (policy.completion().returnUrl() != null) origins.validate(policy.completion().returnUrl());
    }
    private void validateAssets(SetupPolicy policy) {
        if (policy.branding().logoAssetId() != null && availableAsset(policy.branding().logoAssetId()) == null) throw SetupPolicy.invalid();
    }
    private void requireScope(SetupLinkActor actor, String organizationId) {
        Objects.requireNonNull(actor);
        if (instanceManagement) { requireOwner(actor); return; }
        if (organizationId == null) { actor.requirePlatformAdmin(); return; }
        OrganizationModel organization = organizations.apply(organizationId);
        if (organization == null || !organization.isEnabled()) throw new SetupLinkActor.AccessDeniedException("Organization access denied");
        actor.requireManage(organization);
    }
    private SetupProfileEntity required(String id, boolean lock) {
        if (instanceManagement) return owned(id, lock);
        SetupProfileEntity row = store.find(realmId, id, lock);
        if (row != null && !row.isInstanceScope()) return row;
        String master = masterId();
        row = master == null ? null : store.find(master, id, lock);
        if (row != null && !row.isInstanceScope()) row = null;
        if (row == null) throw new ProfileNotFoundException();
        return row;
    }
    private SetupProfileEntity owned(String id, boolean lock) {
        SetupProfileEntity row = store.find(realmId, id, lock);
        if (row == null || row.isInstanceScope() != instanceManagement) throw new ProfileNotFoundException();
        return row;
    }
    private SetupProfileRevisionEntity requiredRevision(SetupProfileEntity row, int revision) {
        if (revision < 1 || revision > row.getLatestRevision()) throw new ProfileNotFoundException();
        SetupProfileRevisionEntity result = store.revision(row.getRealmId(), row.getId(), revision);
        if (result == null) throw new ProfileNotFoundException();
        return result;
    }
    private SetupProfileRevisionEntity revision(SetupProfileEntity row, SetupPolicy policy, SetupLinkActor actor, long now) {
        return new SetupProfileRevisionEntity(UUID.randomUUID().toString(), row.getRealmId(), row.getId(), row.getLatestRevision(), policy, actor.userId(), now);
    }
    private SetupProfileView view(SetupProfileEntity row, SetupProfileRevisionEntity revision) {
        return new SetupProfileView(row.getId(), row.getName(), row.isEnabled(), row.getVersion(), revision.getRevision(), SetupPolicy.parse(revision.getPolicyJson()), revision.getPolicyHash(), scope(row));
    }
    private void requireOwner(SetupLinkActor actor) {
        actor.requirePlatformAdmin();
        if (instanceManagement && (!instanceAdmin.getAsBoolean() || !realmId.equals(masterId())))
            throw new SetupLinkActor.AccessDeniedException("Instance profile administration denied");
    }
    private String masterId() { var master = instanceRegistry.get(); return master == null ? null : master.getId(); }
    private static String scope(SetupProfileEntity row) { return row.isInstanceScope() ? "INSTANCE" : "REALM"; }
    private ProfileReference effectiveDefault() {
        if (instanceManagement) return defaultReference(requireNativeRealm(), true);
        var local = defaultProfile.get();
        if (local != null) return local;
        var master = instanceRegistry.get();
        var reference = master == null ? null : defaultReference(master, true);
        if (reference != null) {
            var row = store.find(master.getId(), reference.profileId(), false);
            if (row == null || !row.isInstanceScope()) throw new ProfileNotFoundException();
        }
        return reference;
    }
    private SetupBrandAssetEntity availableAsset(String id) {
        var local = store.asset(realmId, id);
        if (local != null && local.isInstanceScope() == instanceManagement) return local;
        if (instanceManagement) return null;
        String master = masterId();
        var shared = master == null ? null : store.asset(master, id);
        return shared != null && shared.isInstanceScope() ? shared : null;
    }
    private CompletionUrlPolicy completionPolicy() {
        return instanceManagement ? new CompletionUrlPolicy(instanceOrigins(requireNativeRealm()), false)
                : completionOrigins.get();
    }
    private RealmModel requireNativeRealm() {
        if (realm == null) throw new IllegalStateException("Native realm required");
        return realm;
    }
    private static Set<String> nativeAttributeNames(KeycloakSession session) {
        UserProfileProvider provider = session.getProvider(UserProfileProvider.class);
        var config = provider == null ? null : provider.getConfiguration();
        if (config == null || config.getAttributes() == null) return Set.of();
        Set<String> names = new HashSet<>();
        config.getAttributes().forEach(attribute -> names.add(attribute.getName()));
        return Set.copyOf(names);
    }
    private static Set<String> origins(RealmModel realm) {
        return configuredOrigins(realm, COMPLETION_ORIGINS_ATTRIBUTE);
    }
    private static Set<String> configuredOrigins(RealmModel realm, String attribute) {
        String value = realm.getAttribute(attribute);
        return value == null || value.isBlank() ? Set.of() : new TreeSet<>(Arrays.asList(value.split("\n")));
    }
    private static Set<String> effectiveOrigins(RealmModel realm, RealmModel master) {
        var result = new TreeSet<>(origins(realm));
        addCompletionOrigins(result, configuredCompletion(realm, false));
        if (master != null) result.addAll(instanceOrigins(master));
        return result;
    }
    private static Set<String> instanceOrigins(RealmModel master) {
        var result = new TreeSet<>(configuredOrigins(master, INSTANCE_COMPLETION_ORIGINS_ATTRIBUTE));
        addCompletionOrigins(result, configuredCompletion(master, true));
        return result;
    }
    private static void addCompletionOrigins(Set<String> origins, SetupPolicy.Completion completion) {
        if (completion.supportUrl() != null) origins.add(CompletionUrlPolicy.origin(CompletionUrl.validateStructure(completion.supportUrl(), false)));
        if (completion.returnUrl() != null) origins.add(CompletionUrlPolicy.origin(CompletionUrl.validateStructure(completion.returnUrl(), false)));
    }
    private static SetupPolicy.Completion configuredCompletion(RealmModel realm, boolean instance) {
        return new SetupPolicy.Completion(realm.getAttribute(instance ? INSTANCE_SUPPORT_URL_ATTRIBUTE : SUPPORT_URL_ATTRIBUTE),
                realm.getAttribute(instance ? INSTANCE_RETURN_URL_ATTRIBUTE : RETURN_URL_ATTRIBUTE));
    }
    private SetupPolicy.Completion inheritedCompletion() {
        var master = instanceManagement ? null : instanceRegistry.get();
        return master == null ? new SetupPolicy.Completion(null, null) : configuredCompletion(master, true);
    }
    private SetupPolicy.Completion completionDefaults() {
        var inherited = inheritedCompletion();
        if (realm == null) return inherited;
        var local = configuredCompletion(realm, instanceManagement);
        return new SetupPolicy.Completion(local.supportUrl() == null ? inherited.supportUrl() : local.supportUrl(),
                local.returnUrl() == null ? inherited.returnUrl() : local.returnUrl());
    }
    private static void writeUrl(RealmModel realm, String attribute, String value) {
        if (value == null) realm.removeAttribute(attribute);
        else realm.setAttribute(attribute, value);
    }
    private static RealmModel nativeMaster(KeycloakSession session) {
        var realms = session.realms();
        return realms == null ? null : realms.getRealmByName(Config.getAdminRealm());
    }
    private static ProfileReference defaultReference(RealmModel realm) {
        return defaultReference(realm, false);
    }
    private static ProfileReference defaultReference(RealmModel realm, boolean instance) {
        String id = realm.getAttribute(instance ? INSTANCE_DEFAULT_PROFILE_ATTRIBUTE : DEFAULT_PROFILE_ATTRIBUTE);
        if (id == null) return null;
        try {
            String revision = realm.getAttribute(instance ? INSTANCE_DEFAULT_REVISION_ATTRIBUTE : DEFAULT_REVISION_ATTRIBUTE);
            return new ProfileReference(id, instance ? null : Integer.valueOf(revision));
        }
        catch (Exception e) { throw new IllegalStateException("Invalid default setup profile"); }
    }

    public record ProfileReference(String profileId, Integer revision) {}
    public static final class StaleProfileException extends RuntimeException {
        public StaleProfileException() { super("Profile version changed"); }
    }
    public static final class ProfileNotFoundException extends RuntimeException {
        public ProfileNotFoundException() { super("Profile not found"); }
    }
}
