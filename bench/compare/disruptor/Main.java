package compare.disruptor;

import com.lmax.disruptor.BusySpinWaitStrategy;
import com.lmax.disruptor.EventHandler;
import com.lmax.disruptor.RingBuffer;
import com.lmax.disruptor.dsl.Disruptor;
import com.lmax.disruptor.dsl.ProducerType;
import com.lmax.disruptor.util.DaemonThreadFactory;
import compare.common.Args;
import compare.common.Decide;
import compare.common.Level;
import compare.common.Message;
import compare.common.Run;
import compare.common.Shape;
import compare.common.Target;
import compare.common.Writer;

/**
 * The load on the LMAX Disruptor, at `none`: the writer publishes each message into one ring, and
 * one handler thread runs the decide step on it, in the ring's order, and acknowledges it.
 *
 * <pre>
 * Main --level none [--payload S] [--rate R] [--seconds T] [--warmup W] [--grace G] --version V
 * </pre>
 */
public final class Main {
    /** The slots of the ring: a power of two, as the Disruptor needs. */
    static final int RING = 1 << 16;

    private Main() {}

    /** One slot of the ring: the number of the message in it, and its bytes. */
    static final class Slot {
        long n;
        final byte[] bytes;

        Slot(int size) {
            bytes = Message.blank(size);
        }
    }

    /** The one handler: the decide step, then the acknowledgement, for each message in turn. */
    static final class Decider implements EventHandler<Slot> {
        final Decide decide = new Decide();
        volatile Run run;

        @Override
        public void onEvent(Slot slot, long sequence, boolean endOfBatch) {
            int at = decide.decide(slot.bytes.length);
            System.arraycopy(slot.bytes, 0, decide.kept(), at, slot.bytes.length);
            run.acked(slot.n, System.nanoTime());
        }
    }

    public static void main(String[] argv) {
        Args args = new Args(argv, Shape.OPTIONS, "version");
        Shape shape = Shape.of(args);
        if (shape.level != Level.NONE) {
            System.err.println("disruptor: --level " + shape.level.label()
                    + ": the Disruptor is a ring in memory, in one process; it runs none only");
            System.exit(2);
        }
        String version = args.get("version", "unknown");
        System.out.println("disruptor " + version + ": " + shape);

        Decider decider = new Decider();
        Disruptor<Slot> disruptor = new Disruptor<>(() -> new Slot(shape.payload), RING,
                DaemonThreadFactory.INSTANCE, ProducerType.SINGLE, new BusySpinWaitStrategy());
        disruptor.handleEventsWith(decider);
        RingBuffer<Slot> ring = disruptor.start();

        Target target = new Target() {
            @Override
            public void started(Run run) {
                decider.run = run;
            }

            @Override
            public String send(long n) {
                // next() waits for a free slot when the ring is full: the writer is blocked.
                long sequence = ring.next();
                Slot slot = ring.get(sequence);
                slot.n = n;
                Message.number(slot.bytes, 0, n);
                ring.publish(sequence);
                return null;
            }

            @Override
            public void poll(Run run) {
                // The handler acknowledges each message on its own thread.
            }
        };
        Run run = Writer.drive(shape, target);
        disruptor.halt();
        System.out.println(run.summary());
        System.out.println(run.line("disruptor", version, 1, "inproc",
                "wait=busy-spin producer=single ring=" + RING + " claim=next"));
    }
}
