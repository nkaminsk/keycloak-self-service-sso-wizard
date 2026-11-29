/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */
package us.illimite.keycloak.idpsetup.security.network;

import java.net.IDN;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import us.illimite.keycloak.idpsetup.config.DeploymentPolicy;
import us.illimite.keycloak.idpsetup.errors.NetworkPolicyException;
import us.illimite.keycloak.idpsetup.models.network.ResolvedEndpoint;

/** URI and DNS policy that prevents setup inputs from becoming SSRF destinations. */
public final class OutboundNetworkPolicy {

    public static final int MAX_URL_LENGTH = 2048;
    public static final int MAX_REDIRECTS = 3;
    public static final int CONNECT_TIMEOUT_SECONDS = 3;
    public static final int READ_TIMEOUT_SECONDS = 5;
    public static final int TOTAL_TIMEOUT_SECONDS = 10;
    public static final int MAX_RESPONSE_BYTES = 1024 * 1024;

    @FunctionalInterface
    public interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final Set<String> allowedHosts;
    private final List<NetworkRange> allowedNetworks;
    private final boolean developmentMode;
    private final HostResolver resolver;

    public OutboundNetworkPolicy() {
        this(DeploymentPolicy.fromEnvironment(), InetAddress::getAllByName);
    }

    public OutboundNetworkPolicy(DeploymentPolicy policy, HostResolver resolver) {
        this(policy.allowedHosts(), policy.allowedNetworks(), policy.developmentMode(), resolver);
    }

    public OutboundNetworkPolicy(
            Set<String> allowedHosts,
            List<String> allowedNetworks,
            boolean developmentMode,
            HostResolver resolver) {
        this.allowedHosts = (allowedHosts == null ? Set.<String>of() : allowedHosts).stream()
                .map(OutboundNetworkPolicy::normalizeConfiguredHost)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        this.allowedNetworks = (allowedNetworks == null ? List.<String>of() : allowedNetworks).stream()
                .map(NetworkRange::parse).toList();
        this.developmentMode = developmentMode;
        this.resolver = java.util.Objects.requireNonNull(resolver, "resolver");
    }

    public ResolvedEndpoint validateHttpsEndpoint(String value) {
        Parsed parsed = parse(value, developmentMode);
        Set<InetAddress> addresses = resolve(parsed.host());
        boolean exactHostAllowed = allowedHosts.contains(parsed.host());

        if ("http".equals(parsed.uri().getScheme())) {
            if (!developmentMode || addresses.stream().anyMatch(address -> !address.isLoopbackAddress())) {
                throw new NetworkPolicyException("invalid_scheme");
            }
        } else {
            for (InetAddress address : addresses) {
                if (isProhibited(address) && !exactHostAllowed && !isAllowedNetwork(address)
                        && !(developmentMode && address.isLoopbackAddress())) {
                    throw new NetworkPolicyException("prohibited_address");
                }
            }
        }
        return new ResolvedEndpoint(parsed.uri(), addresses);
    }

    /** Canonical URI for origin approval and persistence. DNS policy is enforced again at send time. */
    public static URI normalizeEndpoint(String value, boolean developmentMode) {
        return parse(value, developmentMode).uri();
    }

    private static Parsed parse(String value, boolean developmentMode) {
        if (value == null || value.isBlank() || value.length() > MAX_URL_LENGTH
                || value.chars().anyMatch(character -> character > 127 || Character.isISOControl(character))) {
            throw new NetworkPolicyException("invalid_url");
        }
        try {
            URI input = new URI(value);
            String scheme = input.getScheme() == null ? "" : input.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) && !(developmentMode && "http".equals(scheme))) {
                throw new NetworkPolicyException("invalid_scheme");
            }
            if (input.getUserInfo() != null || input.getFragment() != null || input.getHost() == null
                    || input.getHost().isBlank() || input.getPort() == 0 || input.getPort() > 65535) {
                throw new NetworkPolicyException("invalid_url");
            }
            String host = normalizeHost(input.getHost());
            URI origin = new URI(scheme, null, host, input.getPort(), null, null, null);
            URI normalized = new URI(origin.toASCIIString()
                    + (input.getRawPath() == null ? "" : input.getRawPath())
                    + (input.getRawQuery() == null ? "" : "?" + input.getRawQuery())).normalize();
            return new Parsed(normalized, host);
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new NetworkPolicyException("invalid_url");
        }
    }

    private Set<InetAddress> resolve(String host) {
        try {
            String lookup = host.startsWith("[") && host.endsWith("]")
                    ? host.substring(1, host.length() - 1) : host;
            InetAddress[] resolved = resolver.resolve(lookup);
            if (resolved == null || resolved.length == 0) {
                throw new NetworkPolicyException("unresolved_host");
            }
            return Set.copyOf(new LinkedHashSet<>(Arrays.asList(resolved)));
        } catch (UnknownHostException e) {
            throw new NetworkPolicyException("unresolved_host");
        }
    }

    private boolean isAllowedNetwork(InetAddress address) {
        return allowedNetworks.stream().anyMatch(range -> range.contains(address));
    }

    private static boolean isProhibited(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            return isProhibitedIpv4(bytes);
        }
        if (bytes.length != 16) {
            return true;
        }
        // IPv4-mapped (::ffff:0:0/96) and the NAT64 well-known prefix (64:ff9b::/96) reach the embedded IPv4 host.
        if (prefixEquals(bytes, IPV4_MAPPED_PREFIX) || prefixEquals(bytes, NAT64_WELL_KNOWN_PREFIX)) {
            return isProhibitedIpv4(Arrays.copyOfRange(bytes, 12, 16));
        }
        // Only global unicast 2000::/3 is public. This excludes IPv4-compatible ::/96, discard 100::/64, the
        // RFC 8215 local-use translation prefix 64:ff9b:1::/48, unique-local, link/site-local and multicast.
        if ((bytes[0] & 0xe0) != 0x20) {
            return true;
        }
        int first16 = ((bytes[0] & 0xff) << 8) | (bytes[1] & 0xff);
        int second16 = ((bytes[2] & 0xff) << 8) | (bytes[3] & 0xff);
        if (first16 == 0x2001 && second16 < 0x0200) {
            return true; // 2001::/23 IETF protocol assignments, including Teredo 2001::/32.
        }
        if (first16 == 0x2001 && second16 == 0x0db8) {
            return true; // 2001:db8::/32 documentation.
        }
        if (first16 == 0x3fff && (bytes[2] & 0xf0) == 0) {
            return true; // 3fff::/20 documentation.
        }
        if (first16 == 0x2002) {
            return isProhibitedIpv4(Arrays.copyOfRange(bytes, 2, 6)); // 6to4 embeds the relayed IPv4 host.
        }
        return false;
    }

    private static final byte[] IPV4_MAPPED_PREFIX = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff};
    private static final byte[] NAT64_WELL_KNOWN_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};

    private static boolean prefixEquals(byte[] address, byte[] prefix) {
        return Arrays.equals(address, 0, prefix.length, prefix, 0, prefix.length);
    }

    /** IANA special-purpose IPv4 ranges that are not globally reachable, plus multicast, reserved and broadcast. */
    private static boolean isProhibitedIpv4(byte[] bytes) {
        int a = bytes[0] & 0xff;
        int b = bytes[1] & 0xff;
        int c = bytes[2] & 0xff;
        return a == 0 || a == 10 || a == 127 || a >= 224                 // this network, private, loopback, 224/4, 240/4
                || (a == 100 && b >= 64 && b <= 127)                        // shared address space 100.64/10
                || (a == 169 && b == 254)                                   // link local
                || (a == 172 && b >= 16 && b <= 31)                         // private 172.16/12
                || (a == 192 && b == 168)                                   // private 192.168/16
                || (a == 192 && b == 0 && (c == 0 || c == 2))               // 192.0.0/24 protocol assignments, 192.0.2/24
                || (a == 192 && b == 88 && c == 99)                         // deprecated 6to4 relay anycast
                || (a == 198 && (b == 18 || b == 19))                       // benchmarking 198.18/15
                || (a == 198 && b == 51 && c == 100)                        // documentation
                || (a == 203 && b == 0 && c == 113);                        // documentation
    }

    private static String normalizeConfiguredHost(String host) {
        if (host == null || host.isBlank() || host.contains("://") || host.contains("/") || host.contains("@")) {
            throw new IllegalArgumentException("Invalid allowed host");
        }
        return normalizeHost(host.trim());
    }

    private static String normalizeHost(String host) {
        String unbracketed = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1) : host;
        if (unbracketed.contains(":")) {
            return unbracketed.toLowerCase(Locale.ROOT);
        }
        return IDN.toASCII(unbracketed, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
    }

    private record Parsed(URI uri, String host) {}

    private record NetworkRange(byte[] address, int prefixLength) {
        static NetworkRange parse(String value) {
            if (value == null || !value.contains("/")) {
                throw new IllegalArgumentException("Allowed network must use CIDR notation");
            }
            String[] parts = value.trim().split("/", -1);
            if (parts.length != 2 || !parts[0].matches("[0-9A-Fa-f:.]+")) {
                throw new IllegalArgumentException("Invalid allowed network");
            }
            try {
                byte[] address = InetAddress.getByName(parts[0]).getAddress();
                int prefix = Integer.parseInt(parts[1]);
                if (prefix < 0 || prefix > address.length * 8) {
                    throw new IllegalArgumentException("Invalid allowed-network prefix");
                }
                return new NetworkRange(address, prefix);
            } catch (UnknownHostException | NumberFormatException e) {
                throw new IllegalArgumentException("Invalid allowed network", e);
            }
        }

        boolean contains(InetAddress candidate) {
            byte[] other = candidate.getAddress();
            if (other.length != address.length) {
                return false;
            }
            int wholeBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int i = 0; i < wholeBytes; i++) {
                if (address[i] != other[i]) return false;
            }
            if (remainingBits == 0) return true;
            int mask = 0xff << (8 - remainingBits);
            return (address[wholeBytes] & mask) == (other[wholeBytes] & mask);
        }
    }
}
