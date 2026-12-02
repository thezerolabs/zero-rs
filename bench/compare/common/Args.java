package compare.common;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The command line of a driver: `--name value` pairs, each name at most once. A name that the
 * driver does not take is refused, so that a mistyped line does not run another load than the one
 * asked for.
 */
public final class Args {
    private final Map<String, String> values = new HashMap<>();

    /** Reads `argv`, which may give the shape's options and the driver's own. */
    public Args(String[] argv, String[] shape, String... own) {
        Set<String> known = new HashSet<>(Arrays.asList(shape));
        known.addAll(List.of(own));
        for (int i = 0; i < argv.length; i += 2) {
            String option = argv[i];
            if (!option.startsWith("--") || !known.contains(option.substring(2))) {
                throw new IllegalArgumentException(option + ": no such option; the options are --"
                        + String.join(", --", known));
            }
            if (i + 1 >= argv.length) {
                throw new IllegalArgumentException(option + ": needs a value");
            }
            if (values.put(option.substring(2), argv[i + 1]) != null) {
                throw new IllegalArgumentException(option + ": given twice");
            }
        }
    }

    /** The value of an option, or `otherwise` when it was not given. */
    public String get(String name, String otherwise) {
        return values.getOrDefault(name, otherwise);
    }

    /** The value of an option that must be given. */
    public String need(String name) {
        String value = values.get(name);
        if (value == null) {
            throw new IllegalArgumentException("--" + name + " must be given");
        }
        return value;
    }

    /** A whole number, or `otherwise` when it was not given. */
    public long whole(String name, long otherwise) {
        String value = values.get(name);
        if (value == null) {
            return otherwise;
        }
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--" + name + " " + value + ": a whole number");
        }
    }

    /**
     * A number of seconds, such as `1800` or `0.2`, as it is written: it is printed back so in the
     * line of a run, and turned into nanoseconds exactly.
     */
    public BigDecimal seconds(String name, String otherwise) {
        String value = values.getOrDefault(name, otherwise);
        try {
            BigDecimal seconds = new BigDecimal(value);
            if (seconds.signum() < 0) {
                throw new NumberFormatException();
            }
            return seconds;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--" + name + " " + value + ": a number of seconds");
        }
    }

    /** Seconds as whole nanoseconds, rounded down. */
    public static long nanos(BigDecimal seconds) {
        return seconds.movePointRight(9).setScale(0, RoundingMode.DOWN).longValueExact();
    }
}
