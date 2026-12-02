package compare.common;

import java.util.Map;
import java.util.TreeMap;

/**
 * What a run measured: every message of the run is acknowledged, refused, unanswered or unsent,
 * and each acknowledged one has its latency from when it was due.
 *
 * <p>Answers may come on the writer's thread or on a thread of the system's client: {@link #acked},
 * {@link #ackedThrough} and {@link #refused} take a lock, which no other thread holds for long.
 * An answer that comes after the writer stopped is not counted: its message stays unanswered.
 */
public final class Run {
    /** The run's shape. */
    public final Shape shape;
    /** When the schedule started, by {@link System#nanoTime()}. */
    final long start;
    /** The messages of the warm-up, which come first and are not measured. */
    final long warm;
    /** The messages of the warm-up and of the run. */
    final long total;
    /** When the writer stops: at most `grace` after the last message was due. */
    final long giveUp;

    /** The furthest behind its schedule the writer was, in nanoseconds; the writer's thread alone writes it. */
    long behindMax;

    private long answered;
    private long acked;
    private long refused;
    private long unanswered;
    private long unsent;
    private boolean stopped;
    private final Histogram latency = new Histogram();
    private final Map<String, Long> refusals = new TreeMap<>();

    Run(Shape shape, long start) {
        this.shape = shape;
        this.start = start;
        this.warm = shape.warmupMessages();
        this.total = warm + shape.scheduled();
        this.giveUp = start + Shape.dueAfter(Math.max(0, total - 1), shape.rate) + Args.nanos(shape.grace);
    }

    /** When message `n` is due, by {@link System#nanoTime()}. */
    public long due(long n) {
        return start + Shape.dueAfter(n, shape.rate);
    }

    /** Message `n` was acknowledged; `now` is the clock read once the acknowledgement was in hand. */
    public synchronized void acked(long n, long now) {
        if (stopped) {
            return;
        }
        answered++;
        if (n >= warm) {
            acked++;
            latency.record(now - due(n));
        }
    }

    /**
     * Messages `from` to `through`, both included, were acknowledged by one answer that covers them
     * all, read at `now`.
     */
    public synchronized void ackedThrough(long from, long through, long now) {
        for (long n = from; n <= through; n++) {
            acked(n, now);
        }
    }

    /** Message `n` was turned down, for the reason given. */
    public synchronized void refused(long n, String why) {
        if (stopped) {
            return;
        }
        answered++;
        if (n >= warm) {
            refused++;
            refusals.merge(why == null ? "unknown" : why, 1L, Long::sum);
        }
    }

    /** Whether each of the first `handed` messages has had its answer. */
    synchronized boolean allAnswered(long handed) {
        return answered >= handed;
    }

    /** The writer stopped, having handed over or tried the first `next` messages. */
    synchronized void stop(long next) {
        stopped = true;
        unsent = total - Math.max(next, warm);
        unanswered = Math.max(0, next - warm) - acked - refused;
    }

    /** The messages that were not acknowledged. */
    public synchronized long missed() {
        return refused + unanswered + unsent;
    }

    /**
     * The one line every driver prints for a run, with the README's fields in its order, and then
     * `own`, the fields of the driver's own (none if empty). A value has no space in it.
     */
    public synchronized String line(String system, String version, int nodes, String transport, String own) {
        StringBuilder line = new StringBuilder("compare");
        field(line, "system", system);
        field(line, "version", version);
        field(line, "level", shape.level.label());
        field(line, "nodes", Integer.toString(nodes));
        field(line, "transport", transport);
        field(line, "payload", Integer.toString(shape.payload));
        field(line, "rate", Long.toString(shape.rate));
        field(line, "seconds", Shape.plain(shape.seconds));
        field(line, "warmup", Shape.plain(shape.warmup));
        field(line, "scheduled", Long.toString(total - warm));
        field(line, "acked", Long.toString(acked));
        field(line, "refused", Long.toString(refused));
        field(line, "unanswered", Long.toString(unanswered));
        field(line, "unsent", Long.toString(unsent));
        field(line, "missed", Long.toString(missed()));
        field(line, "behind_max_ns", Long.toString(behindMax));
        field(line, "count", Long.toString(latency.count()));
        field(line, "mean_ns", Long.toString(latency.mean()));
        field(line, "p50_ns", Long.toString(latency.quantile(0.5)));
        field(line, "p99_ns", Long.toString(latency.quantile(0.99)));
        field(line, "p99.9_ns", Long.toString(latency.quantile(0.999)));
        field(line, "p99.99_ns", Long.toString(latency.quantile(0.9999)));
        field(line, "max_ns", Long.toString(latency.max()));
        if (!own.isEmpty()) {
            line.append(' ').append(own);
        }
        return line.toString();
    }

    private static void field(StringBuilder line, String name, String value) {
        String v = value == null || value.isEmpty() ? "unknown" : value.replaceAll("\\s+", "_");
        line.append(' ').append(name).append('=').append(v);
    }

    /** The run for a person to read; {@link #line} is what a program reads. */
    public synchronized String summary() {
        StringBuilder s = new StringBuilder();
        s.append("  ").append(total - warm).append(" messages due: ").append(acked).append(" acknowledged, ")
                .append(refused).append(" refused, ").append(unanswered).append(" unanswered, ")
                .append(unsent).append(" unsent");
        if (!refusals.isEmpty()) {
            s.append(' ').append(refusals);
        }
        s.append("; the writer was at most ").append(behindMax / 1000).append(" µs behind its schedule\n");
        s.append("  latency ns from when each was due: p50 ").append(latency.quantile(0.5))
                .append("  p99 ").append(latency.quantile(0.99))
                .append("  p99.9 ").append(latency.quantile(0.999))
                .append("  p99.99 ").append(latency.quantile(0.9999))
                .append("  max ").append(latency.max())
                .append("  mean ").append(latency.mean())
                .append("  samples ").append(latency.count());
        return s.toString();
    }

    /** The acknowledged count, for the checks. */
    synchronized long ackedCount() {
        return acked;
    }

    /** The refused count, for the checks. */
    synchronized long refusedCount() {
        return refused;
    }

    /** The unanswered count, for the checks. */
    synchronized long unansweredCount() {
        return unanswered;
    }

    /** The unsent count, for the checks. */
    synchronized long unsentCount() {
        return unsent;
    }

    /** The latencies, for the checks. */
    synchronized Histogram latency() {
        return latency;
    }
}
