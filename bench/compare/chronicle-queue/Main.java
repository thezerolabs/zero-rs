package compare.chronicle;

import compare.common.Args;
import compare.common.Level;
import compare.common.Message;
import compare.common.Run;
import compare.common.Shape;
import compare.common.Target;
import compare.common.Writer;
import java.io.File;
import net.openhft.chronicle.queue.ChronicleQueue;
import net.openhft.chronicle.queue.ExcerptAppender;
import net.openhft.chronicle.queue.impl.single.SingleChronicleQueueBuilder;
import net.openhft.chronicle.wire.DocumentContext;

/**
 * The load on Chronicle Queue, at `none`: the writer appends each message to one queue, in the
 * writer's process, and the append's return is the acknowledgement.
 *
 * <pre>
 * Main --level none --dir PATH [--payload S] [--rate R] [--seconds T] [--warmup W] [--grace G] --version V
 * </pre>
 */
public final class Main {
    private Main() {}

    public static void main(String[] argv) {
        Args args = new Args(argv, Shape.OPTIONS, "version", "dir");
        Shape shape = Shape.of(args);
        if (shape.level != Level.NONE) {
            System.err.println("chronicle-queue: --level " + shape.level.label()
                    + ": the open-source queue runs none only (see README.md)");
            System.exit(2);
        }
        String version = args.get("version", "unknown");
        File dir = new File(args.need("dir"), "queue");
        System.out.println("chronicle-queue " + version + ": " + shape + ", queue in " + dir);

        byte[] message = Message.blank(shape.payload);
        Run run;
        try (ChronicleQueue queue = SingleChronicleQueueBuilder.single(dir.getPath()).build()) {
            ExcerptAppender appender = queue.acquireAppender();
            Target target = new Target() {
                private Run current;

                @Override
                public void started(Run run) {
                    current = run;
                }

                @Override
                public String send(long n) {
                    Message.number(message, 0, n);
                    try (DocumentContext document = appender.writingDocument()) {
                        document.wire().bytes().write(message);
                    }
                    // The append has returned: the message is in the queue, in order.
                    current.acked(n, System.nanoTime());
                    return null;
                }

                @Override
                public void poll(Run run) {
                    // Each append is acknowledged as it returns, on the writer's thread.
                }
            };
            run = Writer.drive(shape, target);
        }
        System.out.println(run.summary());
        System.out.println(run.line("chronicle-queue", version, 1, "inproc", "storage=mapped-file roll=default"));
    }
}
