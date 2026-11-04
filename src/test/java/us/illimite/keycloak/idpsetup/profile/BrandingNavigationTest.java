package us.illimite.keycloak.idpsetup.profile;

import static org.junit.Assert.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.util.Set;
import javax.imageio.ImageIO;
import org.junit.Test;

public class BrandingNavigationTest {
    @Test public void brandingKeepsFixedAttributionAndPlainBoundedFields() {
        assertEquals("Powered by SSO Setup Links", SetupBrandingPolicy.ATTRIBUTION);
        new SetupPolicy.Branding("Acme", null, "#004488");
        for (String name : Set.of("<img src=x>", "bad\nname", "x".repeat(81))) {
            assertThrows(IllegalArgumentException.class, () -> new SetupPolicy.Branding(name, null, "#004488"));
        }
        assertThrows(IllegalArgumentException.class, () -> new SetupPolicy.Branding("Acme", "https://tracker/logo.png", "#004488"));
        assertThrows(IllegalArgumentException.class, () -> new SetupPolicy.Branding("Acme", null, "red; background:url(x)"));
    }

    @Test public void exactOriginsAndNoCapabilityQueryValues() {
        CompletionUrlPolicy policy = new CompletionUrlPolicy(Set.of("https://example.com"), false);
        assertEquals("https://example.com/help", policy.validate("https://EXAMPLE.com:443/help"));
        for (String url : Set.of("http://example.com/help", "https://example.com.evil/help", "https://user@example.com/help", "//example.com", "https://example.com/help?ticket=secret", "https://example.com/help?context=secret", "https://example.com/\\evil", "https://example.com/#secret")) {
            assertThrows(url, IllegalArgumentException.class, () -> policy.validate(url));
        }
        assertThrows(IllegalArgumentException.class, () -> new CompletionUrlPolicy(Set.of("https://*.example.com"), false));
        assertThrows(IllegalArgumentException.class, () -> new CompletionUrlPolicy(Set.of("http://localhost:3000"), false));
        assertEquals("http://localhost:3000/done", new CompletionUrlPolicy(Set.of("http://localhost:3000"), true).validate("http://localhost:3000/done"));
    }

    @Test public void assetsAreBoundedDecodedAndReencoded() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(new BufferedImage(8, 6, BufferedImage.TYPE_INT_ARGB), "png", out);
        var decoded = SetupBrandingPolicy.decode(out.toByteArray());
        assertEquals(8, decoded.width());
        assertEquals(6, decoded.height());
        assertEquals("image/png", decoded.mimeType());
        assertThrows(IllegalArgumentException.class, () -> SetupBrandingPolicy.decode("<svg/>".getBytes()));
        assertThrows(IllegalArgumentException.class, () -> SetupBrandingPolicy.decode(new byte[SetupBrandingPolicy.MAX_BYTES + 1]));
        byte[] png = out.toByteArray();
        byte[] polyglot = java.util.Arrays.copyOf(png, png.length + 8);
        System.arraycopy("<script>".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, polyglot, png.length, 8);
        assertThrows(IllegalArgumentException.class, () -> SetupBrandingPolicy.decode(polyglot));
        out.reset();
        ImageIO.write(new BufferedImage(2049, 1, BufferedImage.TYPE_INT_RGB), "png", out);
        assertThrows(IllegalArgumentException.class, () -> SetupBrandingPolicy.decode(out.toByteArray()));
    }
}
