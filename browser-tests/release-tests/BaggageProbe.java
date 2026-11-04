import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import io.opentelemetry.api.baggage.Baggage;
import io.opentelemetry.api.baggage.propagation.W3CBaggagePropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.TextMapGetter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Iterator;

/** Bounded regression against exact runtime JARs; this is not an HTTP exploit. */
public class BaggageProbe {
    private static Baggage extract(String... headers) {
        var carrier = Map.of("baggage", List.of(headers));
        var getter = new TextMapGetter<Map<String, List<String>>>() {
            public Iterable<String> keys(Map<String, List<String>> value) { return value.keySet(); }
            public String get(Map<String, List<String>> value, String key) {
                return value.containsKey(key) ? value.get(key).get(0) : null;
            }
            public Iterator<String> getAll(Map<String, List<String>> value, String key) {
                return value.getOrDefault(key, List.of()).iterator();
            }
        };
        Context extracted = W3CBaggagePropagator.getInstance().extract(Context.root(), carrier, getter);
        return Baggage.fromContext(extracted);
    }
    public static void main(String[] args) {
        String header = IntStream.range(0, 128).mapToObj(i -> "fixture" + i + "=v").collect(Collectors.joining(","));
        int retained = extract(header).asMap().size();
        String oversized = "oversized=" + "x".repeat(9000);
        int oversizedRetained = extract(oversized).asMap().size();
        String multibyte = "encoded=" + "%E2%82%AC".repeat(1100);
        int encodedRetained = extract(multibyte).asMap().size();
        int repeatedRetained = extract(header.substring(0, header.indexOf(",fixture64=")),
                header.substring(header.indexOf(",fixture64=") + 1)).asMap().size();
        int repeatedBytesRetained = extract("first=" + "x".repeat(5000), "second=" + "y".repeat(5000)).asMap().size();
        Baggage control = extract("fixture=valid;source=checked", "second=hello%20world");
        boolean controlOk = "valid".equals(control.getEntryValue("fixture"))
                && "hello world".equals(control.getEntryValue("second")) && control.asMap().size() == 2
                && "source=checked".equals(control.getEntry("fixture").getMetadata().getValue());
        System.out.println("{\"requestedEntries\":128,\"headerBytes\":" + header.getBytes(StandardCharsets.UTF_8).length
                + ",\"retainedEntries\":" + retained + ",\"oversizedRetained\":" + oversizedRetained
                + ",\"encodedOversizedRetained\":" + encodedRetained + ",\"repeatedHeaderEntries\":" + repeatedRetained
                + ",\"repeatedHeaderBytesEntries\":" + repeatedBytesRetained + ",\"legitimateControl\":" + controlOk + "}");
        if (retained < 1 || retained > 64 || oversizedRetained != 0 || encodedRetained != 0
                || repeatedRetained < 1 || repeatedRetained > 64 || repeatedBytesRetained != 1 || !controlOk) {
            throw new AssertionError("Runtime baggage limits or legitimate extraction failed");
        }
    }
}
