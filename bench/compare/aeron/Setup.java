package compare.aeron;

import io.aeron.Aeron;
import io.aeron.Publication;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/** What the processes of the Aeron runs share: their streams, and waiting for each other to start. */
final class Setup {
    /** The stream the writer sends on. */
    static final int STREAM = 1001;
    /** The stream the receiver answers on, one answer of 8 bytes for each message. */
    static final int REPLY_STREAM = 1002;
    /** The archive's control stream on its local (IPC) control channel, set in archive.properties. */
    static final int ARCHIVE_CONTROL_STREAM = 10;
    /** How long a process waits for the others to start, and for its streams to connect. */
    static final long SECONDS = 180;
    /** The most fragments one poll takes, and the most polls one look for acknowledgements makes. */
    static final int FRAGMENTS = 256;
    static final int POLLS = 64;

    private Setup() {}

    /** When a wait that starts now gives up. */
    static long deadline() {
        return System.nanoTime() + TimeUnit.SECONDS.toNanos(SECONDS);
    }

    /** Calls `make` until it returns without an exception, or until the deadline. */
    static <T> T retry(long deadline, String what, Supplier<T> make) throws InterruptedException {
        while (true) {
            try {
                return make.get();
            } catch (RuntimeException e) {
                if (System.nanoTime() - deadline > 0) {
                    throw new IllegalStateException(what + " did not come within " + SECONDS + " s", e);
                }
            }
            Thread.sleep(200);
        }
    }

    /** Waits until `done` is true, or fails at the deadline. */
    static void await(long deadline, String what, BooleanSupplier done) throws InterruptedException {
        while (!done.getAsBoolean()) {
            if (System.nanoTime() - deadline > 0) {
                throw new IllegalStateException(what + " did not come within " + SECONDS + " s");
            }
            Thread.sleep(10);
        }
    }

    /** A client of the media driver whose directory is `dir`, once that driver has started. */
    static Aeron connect(String dir, long deadline) throws InterruptedException {
        return retry(deadline, "the media driver in " + dir,
                () -> Aeron.connect(new Aeron.Context().aeronDirectoryName(dir)));
    }

    /**
     * Why an offer did not take a message, in Aeron's own word; null when it took it. ADMIN_ACTION
     * is not given here: the caller offers again at once.
     */
    static String why(long result) {
        if (result > 0) {
            return null;
        }
        if (result == Publication.BACK_PRESSURED) {
            return "BACK_PRESSURED";
        }
        if (result == Publication.NOT_CONNECTED) {
            return "NOT_CONNECTED";
        }
        if (result == Publication.CLOSED) {
            return "CLOSED";
        }
        if (result == Publication.MAX_POSITION_EXCEEDED) {
            return "MAX_POSITION_EXCEEDED";
        }
        return "offer_" + result;
    }
}
