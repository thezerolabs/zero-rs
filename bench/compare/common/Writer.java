package compare.common;

/**
 * The one writer of the load: it hands message `n` to the system when it is due, or as soon after
 * as it can and never before, does not wait for acknowledgements before the next, and does not
 * skip or thin the schedule when it falls behind. It runs on the calling thread, never sleeps, and
 * looks for acknowledgements at least once for every 64 messages it hands over.
 */
public final class Writer {
    /** The most messages handed over before a look for acknowledgements. */
    static final int BURST = 64;

    private Writer() {}

    /**
     * Runs `shape` against `target`: the warm-up, then the run, then at most `grace` seconds more
     * while anything is still unsent or unanswered. Returns what was measured.
     */
    public static Run drive(Shape shape, Target target) {
        Run run = new Run(shape, System.nanoTime());
        target.started(run);
        long next = 0;
        long due = run.due(0);
        while (true) {
            long now = System.nanoTime();
            int burst = 0;
            while (next < run.total && due - now <= 0 && now - run.giveUp < 0 && burst < BURST) {
                if (next >= run.warm) {
                    run.behindMax = Math.max(run.behindMax, now - due);
                }
                String why;
                try {
                    why = target.send(next);
                } catch (Exception e) {
                    why = e.getClass().getSimpleName();
                }
                if (why != null) {
                    run.refused(next, why);
                }
                next++;
                burst++;
                due = run.due(next);
                now = System.nanoTime();
            }
            target.poll(run);
            if (next >= run.total && run.allAnswered(next)) {
                break;
            }
            if (now - run.giveUp >= 0) {
                break;
            }
            Thread.onSpinWait();
        }
        run.stop(next);
        return run;
    }
}
