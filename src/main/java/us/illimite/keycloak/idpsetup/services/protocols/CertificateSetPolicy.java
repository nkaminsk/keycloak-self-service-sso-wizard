package us.illimite.keycloak.idpsetup.services.protocols;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.*;
import java.time.Instant;
import java.util.*;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;

/** Bounded DER certificate sets. Proof trust and activation trust are deliberately separate. */
public final class CertificateSetPolicy {
    private CertificateSetPolicy() {}
    public record Certificate(String fingerprint, String publicKeyFingerprint, String der, long notBefore, long notAfter) {
        public boolean current(Instant now) { return now.getEpochSecond() >= notBefore && now.getEpochSecond() <= notAfter; }
    }
    public record Plan(String probe, String activation) {}
    public static List<Certificate> parse(List<String> values) {
        if (values == null || values.isEmpty() || values.size() > 5) throw invalid();
        TreeMap<String,Certificate> unique = new TreeMap<>();
        for (String value : values) {
            if (value == null || value.length() > 65536 || value.isBlank()) throw invalid();
            try {
                String text = value.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").replaceAll("\\s", "");
                byte[] bytes = Base64.getDecoder().decode(text);
                ByteArrayInputStream in = new ByteArrayInputStream(bytes);
                X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
                if (in.available() != 0 || !Arrays.equals(bytes, cert.getEncoded())) throw invalid();
                String fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                Certificate item = new Certificate(fingerprint, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded())), Base64.getEncoder().encodeToString(cert.getEncoded()),
                        cert.getNotBefore().toInstant().getEpochSecond(),cert.getNotAfter().toInstant().getEpochSecond());
                if (unique.putIfAbsent(fingerprint,item) != null) throw invalid();
            } catch (Exception e) { throw invalid(); }
        }
        return List.copyOf(unique.values());
    }
    public static List<Certificate> current(List<String> values, Instant now) {
        var set = parse(values);
        if (set.stream().anyMatch(c -> !c.current(now))) throw ProtocolValidationException.code("certificate_not_currently_valid", "Every submitted certificate must be valid now");
        return set;
    }
    public static Plan plan(String operation, List<String> submitted, String original, Instant now) {
        var selected = current(submitted,now);
        var old = original == null || original.isBlank() ? List.<Certificate>of() : parse(Arrays.asList(original.split(",",-1)));
        Set<String> oldIds = new HashSet<>(); old.forEach(c -> oldIds.add(c.fingerprint()));
        Set<String> oldKeys = new HashSet<>(); old.forEach(c -> oldKeys.add(c.publicKeyFingerprint()));
        var finalSet = new TreeMap<String,Certificate>();
        switch (operation) {
            case "ADD" -> {
                if (selected.stream().anyMatch(c -> oldKeys.contains(c.publicKeyFingerprint()))) throw invalid();
                old.forEach(c -> finalSet.put(c.fingerprint(),c));
            }
            case "REPLACE" -> {
                // Including any old key would let an old-key-only response prove a purported new key.
                if (selected.stream().anyMatch(c -> oldKeys.contains(c.publicKeyFingerprint()))) throw invalid();
            }
            case "RETIRE" -> {
                if (selected.stream().anyMatch(c -> !oldIds.contains(c.fingerprint()))) throw invalid();
            }
            default -> throw invalid();
        }
        selected.forEach(c -> finalSet.put(c.fingerprint(),c));
        if (finalSet.size() > 5) throw invalid();
        return new Plan(join(selected),join(finalSet.values()));
    }
    public static String join(Collection<Certificate> values) { return String.join(",",values.stream().map(Certificate::der).toList()); }
    private static ProtocolValidationException invalid() { return ProtocolValidationException.invalid("signingCertificate"); }
}
