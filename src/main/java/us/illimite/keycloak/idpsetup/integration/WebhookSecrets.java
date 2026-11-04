package us.illimite.keycloak.idpsetup.integration;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Dedicated deployment key; AES-GCM AAD binds the credential to its owner scope. */
public final class WebhookSecrets {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKeySpec key;
    public WebhookSecrets(byte[] masterKey) {
        if(masterKey==null||masterKey.length!=32) throw new IllegalArgumentException("Dedicated 256-bit webhook key required");
        key=new SecretKeySpec(masterKey.clone(),"AES");
    }
    public static WebhookSecrets fromEnvironment() {
        String configured=System.getenv("KC_IDP_SETUP_WEBHOOK_ENCRYPTION_KEY");
        if(configured==null) throw new IllegalStateException("Webhook encryption key required");
        try { return new WebhookSecrets(Base64.getDecoder().decode(configured)); }
        catch(IllegalArgumentException error) { throw new IllegalStateException("Invalid webhook encryption key"); }
    }
    public byte[] generate() { byte[] secret=new byte[32]; RANDOM.nextBytes(secret); return secret; }
    public String encryptRealm(String realmId,String webhookId,byte[] secret) {
        return encrypt(realmAad(realmId,webhookId),secret);
    }
    private String encrypt(byte[] context,byte[] secret) {
        if(secret==null||secret.length<16||secret.length>128) throw new IllegalArgumentException("Invalid webhook secret");
        byte[] nonce=new byte[12]; RANDOM.nextBytes(nonce);
        try {
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,key,new GCMParameterSpec(128,nonce));
            cipher.updateAAD(context);
            byte[] encrypted=cipher.doFinal(secret);
            byte[] result=Arrays.copyOf(nonce,nonce.length+encrypted.length);
            System.arraycopy(encrypted,0,result,nonce.length,encrypted.length);
            return Base64.getEncoder().encodeToString(result);
        } catch(GeneralSecurityException error) { throw new IllegalStateException("Webhook encryption unavailable",error); }
    }
    public byte[] decryptRealm(String realmId,String webhookId,String stored) {
        return decrypt(realmAad(realmId,webhookId),stored);
    }
    private byte[] decrypt(byte[] context,String stored) {
        try {
            byte[] bytes=Base64.getDecoder().decode(stored);
            if(bytes.length<12+16||bytes.length>256) throw new IllegalArgumentException("Invalid ciphertext");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,bytes,0,12));
            cipher.updateAAD(context);
            return cipher.doFinal(bytes,12,bytes.length-12);
        } catch(GeneralSecurityException|IllegalArgumentException error) { throw new IllegalArgumentException("Webhook credential unavailable"); }
    }
    private static byte[] realmAad(String realmId,String webhookId) {
        if(realmId==null||realmId.isBlank()||webhookId==null||webhookId.isBlank())throw new IllegalArgumentException("Realm notification scope required");
        return ("idp-setup-realm-notification-v1\0"+realmId+"\0"+webhookId).getBytes(StandardCharsets.UTF_8);
    }
}
