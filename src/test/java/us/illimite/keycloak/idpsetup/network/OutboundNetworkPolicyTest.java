/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.net.InetAddress;
import java.util.List;
import java.util.Set;

import org.junit.Test;

public class OutboundNetworkPolicyTest {

    @Test
    public void preservesEncodedPathAndQueryMeaningWhileNormalizingHost() throws Exception {
        OutboundNetworkPolicy policy = new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] {InetAddress.getByName("93.184.216.34")});
        String input = "https://IDP.EXAMPLE/a%20b/slash%2Fsegment?redirect=a%2Fb&literal=%252F";
        assertEquals(input.replace("IDP.EXAMPLE", "idp.example"),
                policy.validateHttpsEndpoint(input).uri().toASCIIString());
    }

    @Test
    public void rejectsLoopbackPrivateLinkLocalMetadataAndIpv6LocalAddresses() {
        OutboundNetworkPolicy policy = literals(false, Set.of(), List.of());
        for (String url : List.of(
                "https://127.0.0.1/",
                "https://10.0.0.1/",
                "https://169.254.169.254/latest/meta-data/",
                "https://[::1]/",
                "https://[fd00:ec2::254]/")) {
            assertEquals(url, "prohibited_address", assertThrows(NetworkPolicyException.class,
                    () -> policy.validateHttpsEndpoint(url)).getCode());
        }
    }

    @Test
    public void rejectsAnyPrivateAnswerToPreventDnsRebinding() throws Exception {
        OutboundNetworkPolicy policy = new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] {
                        InetAddress.getByName("93.184.216.34"),
                        InetAddress.getByName("10.0.0.8")
                });

        assertEquals("prohibited_address", assertThrows(NetworkPolicyException.class,
                () -> policy.validateHttpsEndpoint("https://idp.example/sso")).getCode());
    }

    @Test
    public void normalizesPublicHttpsAndReturnsEveryResolvedAddress() throws Exception {
        OutboundNetworkPolicy policy = new OutboundNetworkPolicy(Set.of(), List.of(), false,
                host -> new InetAddress[] {
                        InetAddress.getByName("93.184.216.34"),
                        InetAddress.getByName("93.184.216.35")
                });

        ResolvedEndpoint endpoint = policy.validateHttpsEndpoint("https://IDP.EXAMPLE/sso/../login");

        assertEquals("https://idp.example/login", endpoint.uri().toASCIIString());
        assertEquals(2, endpoint.addresses().size());
    }

    @Test
    public void exactHostAllowlistOverridesPrivateAddressButNotSchemeSafety() {
        OutboundNetworkPolicy policy = literals(false, Set.of("internal.example"), List.of());

        policy.validateHttpsEndpoint("https://internal.example/sso");
        assertEquals("invalid_scheme", assertThrows(NetworkPolicyException.class,
                () -> policy.validateHttpsEndpoint("http://internal.example/sso")).getCode());
        assertEquals("invalid_url", assertThrows(NetworkPolicyException.class,
                () -> policy.validateHttpsEndpoint("https://user@internal.example/sso#fragment")).getCode());
    }

    @Test
    public void developmentHttpIsLimitedToLoopback() {
        OutboundNetworkPolicy development = literals(true, Set.of(), List.of());
        development.validateHttpsEndpoint("http://127.0.0.1:8080/mock-idp");

        assertEquals("invalid_scheme", assertThrows(NetworkPolicyException.class,
                () -> development.validateHttpsEndpoint("http://10.0.0.5/mock-idp")).getCode());
    }

    private static OutboundNetworkPolicy literals(
            boolean developmentMode, Set<String> allowedHosts, List<String> allowedNetworks) {
        return new OutboundNetworkPolicy(allowedHosts, allowedNetworks, developmentMode,
                host -> "internal.example".equals(host)
                        ? new InetAddress[] {InetAddress.getByName("10.0.0.10")}
                        : InetAddress.getAllByName(host));
    }
}
