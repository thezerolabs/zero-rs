package compare.common;

/**
 * The decide step, for a system that runs a handler for each message: add 1 to a 64-bit counter
 * kept for the stream, and keep the message. A system with no storage of its own keeps the
 * messages here, in memory: the latest 256 MiB of them, each newer one written over the oldest,
 * since a run of the list sends up to 1.9 TB.
 *
 * <p>One thread runs it: the system's handler.
 */
public final class Decide {
    /** The bytes of messages kept. */
    public static final int KEPT = 1 << 28;

    private final byte[] kept = new byte[KEPT];
    private int at;
    private long counter;

    /**
     * Decides a message of `length` bytes: adds 1 to the counter, and returns where in
     * {@link #kept()} the handler copies the message.
     */
    public int decide(int length) {
        if (length > KEPT) {
            throw new IllegalArgumentException("a message of " + length + " bytes is larger than what is kept");
        }
        counter++;
        if (at + length > KEPT) {
            at = 0;
        }
        int where = at;
        at += length;
        return where;
    }

    /** Where the messages are kept. */
    public byte[] kept() {
        return kept;
    }

    /** The counter: how many messages were decided. */
    public long counter() {
        return counter;
    }
}
