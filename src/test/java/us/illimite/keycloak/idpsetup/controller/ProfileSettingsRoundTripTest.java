package us.illimite.keycloak.idpsetup.controller;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Set;
import java.io.ByteArrayInputStream;
import org.keycloak.util.JsonSerialization;

import us.illimite.keycloak.idpsetup.representations.SetupProfileSettings;
public class ProfileSettingsRoundTripTest {
    @Test public void freshNativeSettingsCanBePostedBackWithoutClientNullRepair() throws Exception {
        var settings=new SetupProfileSettings(Set.of(),null,null);
        byte[] wire=JsonSerialization.writeValueAsBytes(settings);
        assertEquals(settings,StrictSetupRequest.read(new ByteArrayInputStream(wire),16384,SetupProfileSettings.class));
    }
}
