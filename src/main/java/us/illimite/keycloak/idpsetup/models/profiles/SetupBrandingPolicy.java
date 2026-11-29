package us.illimite.keycloak.idpsetup.models.profiles;

import java.awt.image.BufferedImage;
import java.io.*;
import java.util.Iterator;
import javax.imageio.*;
import javax.imageio.stream.ImageInputStream;

/** Fixed layout/attribution with a bounded, metadata-free raster asset. No remote fetching. */
public final class SetupBrandingPolicy {
    public static final String ATTRIBUTION = "Powered by SSO Setup Links";
    public static final int MAX_BYTES = 262144;
    public static final int MAX_DIMENSION = 2048;
    private SetupBrandingPolicy() {}

    public static void validate(String name, String logoAssetId, String accent) {
        SetupPolicy.plain(name, 80);
        if (logoAssetId != null && !logoAssetId.matches("[a-f0-9-]{36}")) throw SetupPolicy.invalid();
        validateColor(accent);
    }

    static void validateColor(String color) {
        if (color == null || !color.matches("#[0-9a-fA-F]{6}")) throw SetupPolicy.invalid();
    }

    public static final int INTRODUCTION_MAX = 2000;

    /**
     * An optional introduction: 1 to 2,000 characters of plain text. Line breaks separate paragraphs; other control
     * characters and angle brackets are refused, and the wizard renders it as text (links only for https URLs).
     */
    public static void introduction(String text) {
        if (text == null) return;
        if (text.isBlank() || text.length() > INTRODUCTION_MAX) throw SetupPolicy.invalid();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c < 0x20 && c != '\n') || c == 0x7f || c == '<' || c == '>') throw SetupPolicy.invalid();
        }
    }

    /** Chooses the WCAG-contrasting text token instead of accepting recipient CSS. */
    public static String textColor(String accent) {
        validate("Brand", null, accent);
        int rgb = Integer.parseInt(accent.substring(1), 16);
        double luminance = 0.2126 * linear((rgb >> 16) & 255) + 0.7152 * linear((rgb >> 8) & 255) + 0.0722 * linear(rgb & 255);
        return (luminance + 0.05) / 0.05 >= 1.05 / (luminance + 0.05) ? "#000000" : "#FFFFFF";
    }
    private static double linear(int channel) {
        double value = channel / 255.0;
        return value <= 0.04045 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
    }

    public record Raster(byte[] bytes, String mimeType, int width, int height, String hash) {
        public Raster { bytes = bytes.clone(); }
        @Override public byte[] bytes() { return bytes.clone(); }
    }

    public static Raster decode(byte[] input) {
        if (input == null || input.length == 0 || input.length > MAX_BYTES) throw SetupPolicy.invalid();
        try (ImageInputStream stream = ImageIO.createImageInputStream(new ByteArrayInputStream(input))) {
            Iterator<ImageReader> readers = ImageIO.getImageReaders(stream);
            if (!readers.hasNext()) throw SetupPolicy.invalid();
            ImageReader reader = readers.next();
            try {
                reader.setInput(stream, false, true);
                String format = reader.getFormatName();
                boolean png = format.equalsIgnoreCase("png"), jpeg = format.equalsIgnoreCase("jpeg");
                if (!png && !jpeg) throw SetupPolicy.invalid();
                int width = reader.getWidth(0), height = reader.getHeight(0);
                if (width < 1 || height < 1 || width > MAX_DIMENSION || height > MAX_DIMENSION || reader.getNumImages(true) != 1) throw SetupPolicy.invalid();
                // APNG is not advertised by ImageIO's PNG decoder as multiple frames.
                if (png && hasPngAnimationOrTrailingBytes(input)) throw SetupPolicy.invalid();
                if (jpeg && (input.length < 4 || (input[input.length - 2] & 255) != 0xff
                        || (input[input.length - 1] & 255) != 0xd9)) throw SetupPolicy.invalid();
                BufferedImage image = reader.read(0);
                ByteArrayOutputStream output = new ByteArrayOutputStream();
                if (!ImageIO.write(image, png ? "png" : "jpeg", output) || output.size() > MAX_BYTES) throw SetupPolicy.invalid();
                byte[] safe = output.toByteArray();
                return new Raster(safe, png ? "image/png" : "image/jpeg", width, height, SetupPolicy.sha256(safe));
            } finally { reader.dispose(); }
        } catch (IOException | RuntimeException e) { throw SetupPolicy.invalid(); }
    }

    private static boolean hasPngAnimationOrTrailingBytes(byte[] input) {
        if (input.length < 20) throw SetupPolicy.invalid();
        int offset = 8;
        while (offset + 12 <= input.length) {
            long length = ((input[offset] & 255L) << 24) | ((input[offset + 1] & 255L) << 16)
                    | ((input[offset + 2] & 255L) << 8) | (input[offset + 3] & 255L);
            if (length > input.length - offset - 12) throw SetupPolicy.invalid();
            if (input[offset + 4] == 'a' && input[offset + 5] == 'c' && input[offset + 6] == 'T' && input[offset + 7] == 'L') return true;
            if (input[offset + 4] == 'I' && input[offset + 5] == 'E' && input[offset + 6] == 'N'
                    && input[offset + 7] == 'D') return length != 0 || offset + 12 != input.length;
            offset += (int) length + 12;
        }
        throw SetupPolicy.invalid();
    }
}
