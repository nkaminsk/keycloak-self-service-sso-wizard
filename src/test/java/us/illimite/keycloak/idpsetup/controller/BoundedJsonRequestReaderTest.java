/* Copyright 2025 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.idpsetup.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import org.junit.Test;

import us.illimite.keycloak.idpsetup.representations.SetupExchangeRequest;

public class BoundedJsonRequestReaderTest {
    @Test
    public void rejectsChunkedBodyPastLimit() {
        assertThrows(BoundedJsonRequestReader.RequestTooLargeException.class,
                () -> BoundedJsonRequestReader.read(new ByteArrayInputStream(new byte[1025]), 1024,
                        SetupExchangeRequest.class));
    }

    @Test
    public void parsesOnlyAfterBoundedReadSucceeds() throws Exception {
        byte[] json = "{\"ticket\":\"abc\"}".getBytes(StandardCharsets.UTF_8);
        assertEquals("abc", BoundedJsonRequestReader.read(new ByteArrayInputStream(json), 1024,
                SetupExchangeRequest.class).getTicket());
    }
}
