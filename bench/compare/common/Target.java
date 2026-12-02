package compare.common;

/**
 * The system as the writer sees it: where it hands each message over, and where it looks for
 * acknowledgements. {@link Writer#drive} calls both, from the writer's thread only.
 *
 * <p>What counts as handing over, for every driver alike:
 * <ul>
 * <li>A client call that waits until the system has room (a send that blocks) blocks the writer,
 * which falls behind its schedule; the message is handed over when the call returns.</li>
 * <li>A client answer that the message is not taken, for any reason the system or its client
 * gives, including that it has no room now, is a refusal: the message is counted as refused and
 * not offered again.</li>
 * <li>The one exception is an answer that the client did not look at the message, because it was
 * busy with its own upkeep, and asks to be called again at once (Aeron's ADMIN_ACTION, when a
 * publication moves to its next term). The driver calls again: the message has not been handed
 * over yet, and the writer is held up meanwhile, as by a call that blocks.</li>
 * </ul>
 */
public interface Target {
    /**
     * The run is about to start: its schedule starts now. A system whose acknowledgements come on
     * a thread of its own (a handler, a client's callback) keeps `run` here for that thread, before
     * the first message is handed over.
     */
    default void started(Run run) {}

    /**
     * Hands message `n` over, once. Returns null when the system took it, or why it did not, in a
     * word or two; an exception counts as a refusal too. A system whose acknowledgement is the
     * return of this call itself calls {@link Run#acked} before returning.
     */
    String send(long n) throws Exception;

    /**
     * Looks once for acknowledgements that have come, and gives each to {@link Run#acked} or
     * {@link Run#refused}, reading the clock in the same pass that found it. A system whose
     * client hands acknowledgements to a thread of its own does nothing here.
     */
    void poll(Run run);
}
