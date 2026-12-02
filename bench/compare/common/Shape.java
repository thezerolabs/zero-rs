package compare.common;

import java.math.BigDecimal;
import java.math.BigInteger;

/**
 * One run of the load: messages of `payload` bytes at `rate` a second, for `seconds` after
 * `warmup` seconds that are not measured, and at most `grace` seconds after the last message was
 * due. The options left out are the first run of the README's list: 100 bytes at 100,000 a second
 * for 1,800 seconds, after 60 seconds of warm-up, with 30 seconds of grace.
 */
public final class Shape {
    /** The options of the shape, which every driver takes. */
    public static final String[] OPTIONS = {"level", "payload", "rate", "seconds", "warmup", "grace"};

    /** The smallest message: its number takes eight bytes. */
    public static final int SMALLEST = 8;

    /** The most messages a second a schedule in nanoseconds can hold. */
    public static final long FASTEST = 1_000_000_000L;

    private static final long NANOS = 1_000_000_000L;

    public final Level level;
    public final int payload;
    public final long rate;
    public final BigDecimal seconds;
    public final BigDecimal warmup;
    public final BigDecimal grace;

    public Shape(Level level, int payload, long rate, BigDecimal seconds, BigDecimal warmup, BigDecimal grace) {
        if (payload < SMALLEST) {
            throw new IllegalArgumentException("a message of " + payload
                    + " bytes: it carries its number, so " + SMALLEST + " at least");
        }
        if (rate < 1 || rate > FASTEST) {
            throw new IllegalArgumentException(rate + " messages a second: from 1 to " + FASTEST);
        }
        this.level = level;
        this.payload = payload;
        this.rate = rate;
        this.seconds = seconds;
        this.warmup = warmup;
        this.grace = grace;
    }

    /** The shape a command line gives. */
    public static Shape of(Args args) {
        long payload = args.whole("payload", 100);
        if (payload > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("--payload " + payload + ": too large");
        }
        return new Shape(Level.parse(args.need("level")), (int) payload, args.whole("rate", 100_000),
                args.seconds("seconds", "1800"), args.seconds("warmup", "60"), args.seconds("grace", "30"));
    }

    /**
     * How long after the start of a schedule of `rate` messages a second message `n` is due, in
     * nanoseconds, rounded down. Whole seconds are set apart first, so that nothing overflows.
     */
    public static long dueAfter(long n, long rate) {
        long r = Math.max(1, Math.min(rate, FASTEST));
        return (n / r) * NANOS + (n % r) * NANOS / r;
    }

    /** How many messages are due in `nanos`, rounded down. */
    private long dueIn(long nanos) {
        return BigInteger.valueOf(nanos).multiply(BigInteger.valueOf(rate))
                .divide(BigInteger.valueOf(NANOS)).longValueExact();
    }

    /** The messages of the run: `seconds × rate`, rounded down. */
    public long scheduled() {
        return dueIn(Args.nanos(seconds));
    }

    /** The messages sent before the run, which are not measured. */
    public long warmupMessages() {
        return dueIn(Args.nanos(warmup));
    }

    /** A number of seconds as the line of a run prints it: `1800`, `0.2`. */
    public static String plain(BigDecimal seconds) {
        return seconds.signum() == 0 ? "0" : seconds.stripTrailingZeros().toPlainString();
    }

    /** The run for a person to read. */
    @Override
    public String toString() {
        return "level " + level.label() + ", messages of " + payload + " bytes, " + rate + " a second for "
                + plain(seconds) + " s after " + plain(warmup) + " s of warm-up, at most "
                + plain(grace) + " s of grace";
    }
}
