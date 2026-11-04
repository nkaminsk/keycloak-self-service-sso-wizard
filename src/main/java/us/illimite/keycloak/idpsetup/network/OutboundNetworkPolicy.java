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

import java.net.IDN;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import us.illimite.keycloak.idpsetup.security.DeploymentPolicy;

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
        Parsed parsed = parse(value);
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

    private Parsed parse(String value) {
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
            int first = bytes[0] & 0xff;
            int second = bytes[1] & 0xff;
            return first == 0 || first == 127
                    || (first == 100 && second >= 64 && second <= 127)
                    || (first == 169 && second == 254);
        }
        if (address instanceof Inet6Address) {
            // Unique-local fc00::/7, plus IPv4-mapped IPv6 carrying a prohibited IPv4 address.
            if ((bytes[0] & 0xfe) == 0xfc) {
                return true;
            }
            boolean mapped = true;
            for (int i = 0; i < 10; i++) {
                mapped &= bytes[i] == 0;
            }
            mapped &= (bytes[10] & 0xff) == 0xff && (bytes[11] & 0xff) == 0xff;
            if (mapped) {
                try {
                    return isProhibited(InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16)));
                } catch (UnknownHostException impossible) {
                    return true;
                }
            }
        }
        return false;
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
