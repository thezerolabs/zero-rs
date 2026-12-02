package compare.common;

/** What an acknowledgement promises: the levels of bench/compare/README.md. */
public enum Level {
    /** The message was taken in order and decided, without a wait for any disk. */
    NONE,
    /** The message is on the node's disk, after a flush that has returned. */
    DISK,
    /** A majority of three nodes have the message on disk. */
    QUORUM;

    /** The level a command line names. */
    public static Level parse(String name) {
        switch (name) {
            case "none":
                return NONE;
            case "disk":
                return DISK;
            case "quorum":
                return QUORUM;
            default:
                throw new IllegalArgumentException("--level " + name + ": none, disk or quorum");
        }
    }

    /** The level as the line of a run names it. */
    public String label() {
        return name().toLowerCase(java.util.Locale.ROOT);
    }

    /** How many nodes the level runs. */
    public int nodes() {
        return this == QUORUM ? 3 : 1;
    }
}
