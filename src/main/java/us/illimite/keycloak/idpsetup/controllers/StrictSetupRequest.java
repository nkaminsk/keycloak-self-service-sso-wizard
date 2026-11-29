package us.illimite.keycloak.idpsetup.controllers;

import java.io.*;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.json.JsonMapper;

/** Bounded closed-schema requests for new owner-controlled configuration endpoints. */
final class StrictSetupRequest {
    private static final ObjectMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES,
                    DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES,
                    DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS,
                    DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
            .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT).build();
    static {
        JSON.getFactory().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
        JSON.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(20).maxStringLength(65536).maxNumberLength(20).build());
    }
    private StrictSetupRequest() {}
    static <T> T read(InputStream input, int maxBytes, Class<T> type) {
        try {
            byte[] bytes = bytes(input, maxBytes);
            if (bytes.length == 0) throw new IllegalArgumentException("Invalid setup request");
            T request = JSON.readValue(bytes, type);
            if (request == null) throw new IllegalArgumentException("Invalid setup request");
            return request;
        } catch (IOException error) { throw new IllegalArgumentException("Invalid setup request"); }
    }
    static byte[] bytes(InputStream input, int maxBytes) {
        if (input == null) throw new IllegalArgumentException("Invalid setup request");
        try {
            byte[] bytes = input.readNBytes(maxBytes + 1);
            if (bytes.length > maxBytes) throw new BoundedRequestException();
            return bytes;
        } catch (IOException error) { throw new IllegalArgumentException("Invalid setup request"); }
    }
    static final class BoundedRequestException extends IllegalArgumentException {}
}
