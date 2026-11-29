/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.controllers;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

import org.keycloak.util.JsonSerialization;

/** Fully bounds request bytes before invoking the JSON parser. */
public final class BoundedJsonRequestReader {
    private BoundedJsonRequestReader() {
    }

    public static <T> T read(InputStream input, int maxBytes, Class<T> type) throws IOException {
        if (input == null) return null;
        ByteArrayOutputStream bounded = new ByteArrayOutputStream(Math.min(maxBytes, 8192));
        byte[] chunk = new byte[8192];
        int total = 0;
        int read;
        while ((read = input.read(chunk)) != -1) {
            total += read;
            if (total > maxBytes) throw new RequestTooLargeException(maxBytes);
            bounded.write(chunk, 0, read);
        }
        if (total == 0) return null;
        return JsonSerialization.readValue(new ByteArrayInputStream(bounded.toByteArray()), type);
    }

    public static final class RequestTooLargeException extends IOException {
        public RequestTooLargeException(int maxBytes) {
            super("Request body exceeds " + maxBytes + " bytes");
        }
    }
}
