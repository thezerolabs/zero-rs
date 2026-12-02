package compare.common;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;

/**
 * Latencies in nanoseconds, in 32 buckets to each power of two, as the zero-rs driver keeps them.
 * A percentile is the top of the bucket its latency fell in, and never above the largest latency:
 * never under the true figure, and never more than 1/32 of it over. The count, the largest value
 * and the mean are exact: the sum is kept in 128 bits.
 *
 * <p>Not safe for two threads at once; {@link Run} holds its own under a lock.
 */
public final class Histogram {
    private static final int SUB_BITS = 5;
    private static final long SUB = 1L << SUB_BITS;
    /** Values below 32 have a bucket each; each power of two above, up to 2^63, has 32. */
    private static final int BUCKETS = (63 - SUB_BITS + 1) * (int) SUB;

    private final long[] counts = new long[BUCKETS];
    private long total;
    private long max;
    private long min = Long.MAX_VALUE;
    private long sumLow;
    private long sumHigh;

    static int bucket(long v) {
        if (v < SUB) {
            return (int) v;
        }
        int e = 63 - Long.numberOfLeadingZeros(v);
        long sub = (v >>> (e - SUB_BITS)) & (SUB - 1);
        return (int) ((e - SUB_BITS + 1) * SUB + sub);
    }

    /** The largest value that falls in bucket `i`. */
    static long upper(int i) {
        if (i < SUB) {
            return i;
        }
        int e = (int) (i / SUB) + SUB_BITS - 1;
        long sub = i % SUB;
        long low = (1L << e) | (sub << (e - SUB_BITS));
        return low + ((1L << (e - SUB_BITS)) - 1);
    }

    /** Records one latency. A negative one, which a clock that never goes back cannot give, counts as 0. */
    public void record(long value) {
        long v = Math.max(0, value);
        counts[bucket(v)]++;
        total++;
        long sum = sumLow + v;
        if (Long.compareUnsigned(sum, sumLow) < 0) {
            sumHigh++;
        }
        sumLow = sum;
        max = Math.max(max, v);
        min = Math.min(min, v);
    }

    /** How many latencies were recorded. */
    public long count() {
        return total;
    }

    /** The largest latency recorded, or 0. */
    public long max() {
        return max;
    }

    /** The smallest latency recorded, or 0. */
    public long min() {
        return total == 0 ? 0 : min;
    }

    /** The mean, to the nearest nanosecond (a half to the even one), or 0. */
    public long mean() {
        if (total == 0) {
            return 0;
        }
        BigInteger sum = BigInteger.valueOf(sumHigh).shiftLeft(64)
                .add(new BigInteger(Long.toUnsignedString(sumLow)));
        return new BigDecimal(sum).divide(BigDecimal.valueOf(total), 0, RoundingMode.HALF_EVEN).longValueExact();
    }

    /**
     * The smallest latency that the fraction `q` of them do not exceed, to the histogram's
     * resolution: the top of the bucket of the latency of rank ⌈q × count⌉, and never above the
     * largest. 0 when nothing was recorded.
     */
    public long quantile(double q) {
        if (total == 0) {
            return 0;
        }
        double clamped = Math.max(0.0, Math.min(1.0, q));
        long rank = Math.max(1, Math.min(total, (long) Math.ceil(clamped * (double) total)));
        long seen = 0;
        for (int i = 0; i < BUCKETS; i++) {
            seen += counts[i];
            if (seen >= rank) {
                return Math.min(upper(i), max);
            }
        }
        return max;
    }
}
