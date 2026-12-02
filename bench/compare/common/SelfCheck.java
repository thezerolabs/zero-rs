package compare.common;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.util.Arrays;
import java.util.SplittableRandom;
import java.util.concurrent.ConcurrentLinkedQueue;

/**
 * The checks of the code the drivers share, which `run.sh --self-check` compiles and runs: the
 * schedule, the shape, the messages, the latencies, the line of a run, and the writer against
 * systems made up here (one that acknowledges each message at the next look, one that refuses
 * all, one that never answers, one whose send throws, one that is slow to take a message, and one
 * that acknowledges on a thread of its own). It prints each check that failed, then
 * `compare: self-check: passed N, failed M`, and exits 1 if any failed.
 */
public final class SelfCheck {
    /** The fields of the line of a run, in the order of bench/compare/README.md. */
    static final String[] FIELDS = {"system", "version", "level", "nodes", "transport", "payload", "rate",
        "seconds", "warmup", "scheduled", "acked", "refused", "unanswered", "unsent", "missed", "behind_max_ns",
        "count", "mean_ns", "p50_ns", "p99_ns", "p99.9_ns", "p99.99_ns", "max_ns"};

    private int passed;
    private int failed;

    private SelfCheck() {}

    public static void main(String[] argv) throws Exception {
        SelfCheck c = new SelfCheck();
        c.schedule();
        c.shape();
        c.message();
        c.histogram();
        c.decide();
        c.line();
        c.writer();
        System.out.println("compare: self-check: passed " + c.passed + ", failed " + c.failed);
        System.exit(c.failed == 0 ? 0 : 1);
    }

    private void check(boolean ok, String what) {
        if (ok) {
            passed++;
        } else {
            failed++;
            System.out.println("compare: self-check: failed: " + what);
        }
    }

    private void equal(long got, long want, String what) {
        check(got == want, what + ": " + got + ", where " + want + " was expected");
    }

    private void equal(String got, String want, String what) {
        check(got.equals(want), what + ": " + got + ", where " + want + " was expected");
    }

    private void refuses(Runnable action, String what) {
        try {
            action.run();
            check(false, what + ": it was taken, and should have been refused");
        } catch (IllegalArgumentException e) {
            check(true, what);
        }
    }

    private static BigDecimal s(String seconds) {
        return new BigDecimal(seconds);
    }

    /** When each message is due: n × 10^9 / R nanoseconds, rounded down, and never an overflow. */
    private void schedule() {
        equal(Shape.dueAfter(0, 1000), 0, "message 0 at 1,000 a second");
        equal(Shape.dueAfter(1, 1000), 1_000_000, "message 1 at 1,000 a second");
        equal(Shape.dueAfter(1, 3), 333_333_333, "message 1 at 3 a second");
        equal(Shape.dueAfter(2, 3), 666_666_666, "message 2 at 3 a second");
        equal(Shape.dueAfter(3, 3), 1_000_000_000, "message 3 at 3 a second");
        equal(Shape.dueAfter(1_800_000_000L, 1_000_000), 1_800_000_000_000L,
                "message 1,800,000,000 at 1,000,000 a second");
        equal(Shape.dueAfter(12_345, Shape.FASTEST), 12_345, "message 12,345 at the fastest rate");
        long step = Shape.dueAfter(1, 7);
        boolean even = true;
        for (long n = 0; n < 1000; n++) {
            long gap = Shape.dueAfter(n + 1, 7) - Shape.dueAfter(n, 7);
            even &= gap == step || gap == step + 1;
        }
        check(even, "at 7 a second, one message is due 142,857,142 or 142,857,143 ns after the one before");
        SplittableRandom random = new SplittableRandom(7);
        BigInteger second = BigInteger.valueOf(1_000_000_000L);
        String wrong = null;
        for (int i = 0; i < 100_000 && wrong == null; i++) {
            long rate = 1 + random.nextLong(Shape.FASTEST);
            long n = random.nextLong(Math.min(1L << 40, rate * 4_000_000_000L));
            long want = BigInteger.valueOf(n).multiply(second).divide(BigInteger.valueOf(rate)).longValueExact();
            if (Shape.dueAfter(n, rate) != want) {
                wrong = "message " + n + " at " + rate + " a second: " + Shape.dueAfter(n, rate) + ", not " + want;
            }
        }
        check(wrong == null, "the schedule against exact arithmetic, 100,000 draws: " + wrong);
    }

    /** The counts of a run, the options of a command line, and what is refused. */
    private void shape() {
        Shape first = new Shape(Level.NONE, 100, 100_000, s("1800"), s("60"), s("30"));
        equal(first.scheduled(), 180_000_000L, "the messages of 1,800 s at 100,000 a second");
        equal(first.warmupMessages(), 6_000_000L, "the messages of 60 s of warm-up at 100,000 a second");
        Shape fastest = new Shape(Level.QUORUM, 1024, 1_000_000, s("1800"), s("60"), s("30"));
        equal(fastest.scheduled(), 1_800_000_000L, "the messages of 1,800 s at 1,000,000 a second");
        Shape third = new Shape(Level.DISK, 8, 3, s("1.5"), s("0"), s("1"));
        equal(third.scheduled(), 4, "the messages of 1.5 s at 3 a second, rounded down");
        equal(third.warmupMessages(), 0, "no warm-up");
        refuses(() -> new Shape(Level.NONE, 7, 1000, s("1"), s("1"), s("1")), "a message of 7 bytes");
        refuses(() -> new Shape(Level.NONE, 8, 0, s("1"), s("1"), s("1")), "a rate of 0");
        refuses(() -> new Shape(Level.NONE, 8, Shape.FASTEST + 1, s("1"), s("1"), s("1")), "a rate above the fastest");
        equal(Shape.plain(s("1800")), "1800", "1800 s as the line prints it");
        equal(Shape.plain(s("0.50")), "0.5", "0.50 s as the line prints it");
        equal(Shape.plain(s("0.000")), "0", "0.000 s as the line prints it");
        equal(Shape.plain(s("1E+3")), "1000", "1E+3 s as the line prints it");
        equal(Args.nanos(s("1.5")), 1_500_000_000L, "1.5 s in nanoseconds");
        equal(Args.nanos(s("0.0000000019")), 1, "a part of a nanosecond, rounded down");
        Args args = new Args(new String[] {"--level", "quorum", "--payload", "1024", "--seconds", "0.5", "--dir", "/d"},
                Shape.OPTIONS, "dir");
        Shape parsed = Shape.of(args);
        check(parsed.level == Level.QUORUM && parsed.payload == 1024 && parsed.rate == 100_000
                && Shape.plain(parsed.seconds).equals("0.5") && Shape.plain(parsed.warmup).equals("60")
                && Shape.plain(parsed.grace).equals("30"), "a command line, with the defaults: " + parsed);
        equal(args.get("dir", ""), "/d", "an option of the driver's own");
        equal(Level.QUORUM.nodes(), 3, "the nodes of quorum");
        equal(Level.DISK.label(), "disk", "the label of disk");
        refuses(() -> new Args(new String[] {"--levle", "none"}, Shape.OPTIONS), "a mistyped option");
        refuses(() -> new Args(new String[] {"--rate", "1", "--rate", "2"}, Shape.OPTIONS), "an option given twice");
        refuses(() -> new Args(new String[] {"--rate"}, Shape.OPTIONS), "an option without its value");
        refuses(() -> Shape.of(new Args(new String[] {"--level", "fast"}, Shape.OPTIONS)), "a level that is not one");
        refuses(() -> Shape.of(new Args(new String[] {"--level", "none", "--seconds", "-1"}, Shape.OPTIONS)),
                "a run of -1 s");
        refuses(() -> Shape.of(new Args(new String[] {"--level", "none", "--rate", "1k"}, Shape.OPTIONS)),
                "a rate that is not a whole number");
        refuses(() -> Shape.of(new Args(new String[] {"--payload", "100"}, Shape.OPTIONS)), "no level");
    }

    /** The bytes of a message. */
    private void message() {
        check(Arrays.equals(Message.make(1, 8), new byte[] {1, 0, 0, 0, 0, 0, 0, 0}), "message 1 of 8 bytes");
        byte ab = (byte) 0xAB;
        check(Arrays.equals(Message.make(0x0102030405060708L, 10), new byte[] {8, 7, 6, 5, 4, 3, 2, 1, ab, ab}),
                "the number least significant byte first, then 0xAB");
        for (long n : new long[] {0, 1, 255, 256, -1, Long.MAX_VALUE, Long.MIN_VALUE}) {
            equal(Message.numberOf(Message.make(n, 8), 0), n, "the number " + n + " read back");
        }
        byte[] large = Message.make(5, 1024);
        long filled = 0;
        for (int i = 8; i < large.length; i++) {
            filled += large[i] == ab ? 1 : 0;
        }
        equal(filled, 1016, "the bytes of 0xAB after the number in a message of 1,024 bytes");
        byte[] buffer = Message.blank(16);
        Message.number(buffer, 0, 42);
        equal(Message.numberOf(buffer, 0), 42, "a number written into a buffer of filling");
        equal(buffer[15], ab, "the filling after it");
    }

    /** Never under the true figure, never more than 1/32 over, and exact counts, maximum and mean. */
    private void histogram() {
        Histogram empty = new Histogram();
        check(empty.quantile(0.5) == 0 && empty.mean() == 0 && empty.max() == 0 && empty.count() == 0,
                "an empty histogram gives 0");
        String containment = null;
        for (int i = 0; i < 1887 && containment == null; i++) {
            long top = Histogram.upper(i);
            if (Histogram.bucket(top) != i || Histogram.bucket(top + 1) != i + 1) {
                containment = "bucket " + i + " ends at " + top;
            }
        }
        check(containment == null, "each bucket ends where the next begins: " + containment);
        equal(Histogram.upper(1887), Long.MAX_VALUE, "the last bucket ends at the largest long");
        SplittableRandom random = new SplittableRandom(32);
        String width = null;
        for (int i = 0; i < 200_000 && width == null; i++) {
            long v = random.nextLong(1L << random.nextInt(1, 63));
            long top = Histogram.upper(Histogram.bucket(v));
            if (top < v || top - v > v / 32) {
                width = v + " falls in a bucket that ends at " + top;
            }
        }
        check(width == null, "a value's bucket ends at most 1/32 of it above it: " + width);
        Histogram small = new Histogram();
        for (long v = 0; v < 32; v++) {
            small.record(v);
        }
        equal(small.quantile(1.0), 31, "values under 32 are exact");
        equal(small.quantile(0.5), 15, "the median of 0 to 31");
        equal(small.min(), 0, "the smallest");
        Histogram h = new Histogram();
        int count = 100_000;
        long[] values = new long[count];
        for (int i = 0; i < count; i++) {
            values[i] = (long) Math.exp(random.nextDouble() * Math.log(1e10));
            h.record(values[i]);
        }
        Arrays.sort(values);
        for (double q : new double[] {0.5, 0.9, 0.99, 0.999, 0.9999, 1.0}) {
            long rank = Math.max(1, Math.min(count, (long) Math.ceil(q * count)));
            long truth = values[(int) (rank - 1)];
            long got = h.quantile(q);
            check(got >= truth && got - truth <= truth / 32,
                    "the " + q + " quantile: " + got + " for a true figure of " + truth);
        }
        equal(h.max(), values[count - 1], "the largest");
        equal(h.count(), count, "the count");
        long sum = 0;
        for (long v : values) {
            sum += v;
        }
        equal(h.mean(), BigDecimal.valueOf(sum).divide(BigDecimal.valueOf(count), 0, RoundingMode.HALF_EVEN)
                .longValueExact(), "the mean");
        Histogram halves = new Histogram();
        halves.record(1);
        halves.record(2);
        equal(halves.mean(), 2, "a mean of 1.5, a half to the even one");
        halves.record(3);
        halves.record(4);
        equal(halves.mean(), 2, "a mean of 2.5, a half to the even one");
        Histogram wide = new Histogram();
        for (int i = 0; i < 5; i++) {
            wide.record(Long.MAX_VALUE / 2);
        }
        equal(wide.mean(), Long.MAX_VALUE / 2, "a mean whose sum does not fit in 64 bits");
        Histogram negative = new Histogram();
        negative.record(-5);
        check(negative.max() == 0 && negative.quantile(1.0) == 0, "a negative latency counts as 0");
    }

    /** The decide step's counter, and the messages it keeps. */
    private void decide() {
        Decide d = new Decide();
        equal(d.decide(100), 0, "the first message is kept at the start");
        equal(d.decide(100), 100, "the second after it");
        equal(d.decide(Decide.KEPT - 250), 200, "a large one after them");
        equal(d.decide(100), 0, "one that does not fit at the end is kept over the oldest");
        equal(d.counter(), 4, "the counter");
        refuses(() -> d.decide(Decide.KEPT + 1), "a message larger than what is kept");
    }

    /** The line of a run: the README's fields in its order, and every message counted once. */
    private void line() {
        Shape shape = new Shape(Level.DISK, 100, 1000, s("0.01"), s("0.005"), s("1"));
        Run run = new Run(shape, 0);
        equal(run.warm, 5, "the warm-up of 5 ms at 1,000 a second");
        equal(run.total, 15, "the messages of the warm-up and the run");
        for (long n = 0; n < 8; n++) {
            run.acked(n, run.due(n) + 1000);
        }
        run.refused(8, "full");
        run.stop(12);
        run.acked(9, run.due(9) + 5);
        String line = run.line("made-up", "1.2 beta", 1, "ipc", "own=yes");
        String[] parts = line.split(" ");
        equal(parts[0], "compare", "the line's first word");
        equal(parts.length, 1 + FIELDS.length + 1, "the words of the line");
        String order = null;
        for (int i = 0; i < FIELDS.length && i + 1 < parts.length && order == null; i++) {
            if (!parts[i + 1].startsWith(FIELDS[i] + "=")) {
                order = "field " + (i + 1) + " is " + parts[i + 1] + ", not " + FIELDS[i];
            }
        }
        check(order == null, "the fields in the README's order: " + order);
        check(line.contains(" version=1.2_beta "), "a space in a value: " + line);
        check(line.contains(" level=disk nodes=1 transport=ipc payload=100 rate=1000 seconds=0.01 warmup=0.005 "),
                "the shape in the line: " + line);
        check(line.contains(" scheduled=10 acked=3 refused=1 unanswered=3 unsent=3 missed=7 "),
                "every message of the run counted once, and none after the stop: " + line);
        check(line.contains(" count=3 mean_ns=1000 p50_ns=1000 "), "the latencies: " + line);
        check(line.endsWith(" max_ns=1000 own=yes"), "the driver's own fields at the end: " + line);
        Run early = new Run(shape, 0);
        early.acked(0, 10);
        early.stop(3);
        check(early.line("made-up", "1", 1, "ipc", "").contains(" acked=0 refused=0 unanswered=0 unsent=10 missed=10 "),
                "a run stopped in its warm-up: " + early.line("made-up", "1", 1, "ipc", ""));
    }

    /** A system that acknowledges each message at the next look, and watches how it is handed over. */
    static final class AtOnce implements Target {
        final long[] sentAt;
        long handed;
        long answered;
        int sinceLook;
        int mostBetweenLooks;
        boolean early;
        boolean outOfOrder;

        AtOnce(int messages) {
            sentAt = new long[messages];
        }

        @Override
        public String send(long n) {
            outOfOrder |= n != handed;
            sentAt[(int) n] = System.nanoTime();
            handed++;
            sinceLook++;
            mostBetweenLooks = Math.max(mostBetweenLooks, sinceLook);
            return null;
        }

        @Override
        public void poll(Run run) {
            sinceLook = 0;
            for (; answered < handed; answered++) {
                early |= sentAt[(int) answered] - run.due(answered) < 0;
                run.acked(answered, System.nanoTime());
            }
        }
    }

    /** A system that takes each message and never answers. */
    static final class Silent implements Target {
        @Override
        public String send(long n) {
            return null;
        }

        @Override
        public void poll(Run run) {}
    }

    /** A system whose send throws for every odd message, and never answers the others. */
    static final class Throws implements Target {
        @Override
        public String send(long n) {
            if (n % 2 == 1) {
                throw new IllegalStateException("odd");
            }
            return null;
        }

        @Override
        public void poll(Run run) {}
    }

    /** A system that takes a millisecond to take each message, and acknowledges it at the next look. */
    static final class Slow implements Target {
        long handed;
        long answered;

        @Override
        public String send(long n) {
            long until = System.nanoTime() + 1_000_000;
            while (System.nanoTime() - until < 0) {
                Thread.onSpinWait();
            }
            handed++;
            return null;
        }

        @Override
        public void poll(Run run) {
            for (; answered < handed; answered++) {
                run.acked(answered, System.nanoTime());
            }
        }
    }

    /** A system that acknowledges each message on a thread of its own. */
    static final class Elsewhere implements Target {
        final ConcurrentLinkedQueue<Long> sent = new ConcurrentLinkedQueue<>();
        volatile Run run;
        volatile boolean done;

        @Override
        public String send(long n) {
            sent.add(n);
            return null;
        }

        @Override
        public void poll(Run run) {
            this.run = run;
        }

        void acknowledge() {
            while (!done) {
                Run r = run;
                Long n = r == null ? null : sent.poll();
                if (n == null) {
                    Thread.onSpinWait();
                } else {
                    r.acked(n, System.nanoTime());
                }
            }
        }
    }

    /** The writer against each made-up system. */
    private void writer() throws InterruptedException {
        Shape quick = new Shape(Level.NONE, 16, 1_000_000, s("0.05"), s("0.01"), s("1"));
        AtOnce atOnce = new AtOnce(60_000);
        Run run = Writer.drive(quick, atOnce);
        check(run.ackedCount() == 50_000 && run.missed() == 0 && run.latency().count() == 50_000,
                "a system that acknowledges at once: " + run.summary());
        check(!atOnce.outOfOrder && atOnce.handed == 60_000, "each message handed over once, in order: "
                + atOnce.handed + " handed");
        check(!atOnce.early, "no message handed over before it was due");
        check(atOnce.mostBetweenLooks <= Writer.BURST,
                "a look for acknowledgements every 64 messages at most: " + atOnce.mostBetweenLooks);

        Shape small = new Shape(Level.NONE, 16, 10_000, s("0.05"), s("0.01"), s("1"));
        Target refuses = new Target() {
            @Override
            public String send(long n) {
                return "full";
            }

            @Override
            public void poll(Run r) {}
        };
        run = Writer.drive(small, refuses);
        check(run.refusedCount() == 500 && run.ackedCount() == 0 && run.unansweredCount() == 0
                && run.unsentCount() == 0 && run.summary().contains("{full=500}"),
                "a system that refuses all: " + run.summary());

        Shape graceful = new Shape(Level.NONE, 16, 10_000, s("0.05"), s("0.01"), s("0.2"));
        long began = System.nanoTime();
        run = Writer.drive(graceful, new Silent());
        long took = System.nanoTime() - began;
        check(run.unansweredCount() == 500 && run.unsentCount() == 0 && run.ackedCount() == 0,
                "a system that never answers: " + run.summary());
        check(took >= 250_000_000L, "the writer waits out the grace for answers: it stopped after " + took + " ns");

        run = Writer.drive(small, new Throws());
        check(run.refusedCount() == 250 && run.summary().contains("IllegalStateException=250")
                && run.unansweredCount() == 250, "a send that throws is a refusal: " + run.summary());

        Shape tight = new Shape(Level.NONE, 16, 10_000, s("0.05"), s("0.01"), s("0.3"));
        run = Writer.drive(tight, new Slow());
        check(run.unsentCount() > 0 && run.unansweredCount() == 0
                && run.ackedCount() + run.refusedCount() + run.unansweredCount() + run.unsentCount() == 500,
                "a system slower than the schedule leaves messages unsent: " + run.summary());
        check(run.behindMax > 10_000_000L, "the writer falls behind a slow system: " + run.behindMax + " ns");

        Elsewhere elsewhere = new Elsewhere();
        Thread acknowledging = new Thread(elsewhere::acknowledge, "acknowledging");
        acknowledging.start();
        run = Writer.drive(small, elsewhere);
        elsewhere.done = true;
        acknowledging.join();
        check(run.ackedCount() == 500 && run.missed() == 0, "acknowledgements on another thread: " + run.summary());
    }
}
