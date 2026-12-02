package compare.aeron;

import compare.common.Args;
import compare.common.Level;
import compare.common.Message;
import compare.common.Run;
import compare.common.Shape;
import compare.common.Target;
import compare.common.Writer;
import io.aeron.Aeron;
import io.aeron.ExclusivePublication;
import io.aeron.Publication;
import io.aeron.Subscription;
import io.aeron.archive.client.AeronArchive;
import io.aeron.archive.codecs.SourceLocation;
import io.aeron.archive.status.RecordingPos;
import io.aeron.cluster.client.AeronCluster;
import io.aeron.cluster.client.EgressListener;
import io.aeron.logbuffer.FragmentHandler;
import io.aeron.logbuffer.Header;
import java.nio.ByteOrder;
import java.util.concurrent.TimeUnit;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.status.CountersReader;

/**
 * The writer of the Aeron runs, in a process of its own, a client of a media driver that runs in
 * another (`--aeron` is its directory).
 *
 * <ul>
 * <li>`--mode ipc` or `udp`, at `none`: the writer offers each message on its stream, over shared
 * memory or over UDP on the loopback interface; the receiver ({@link Receiver}) decides it and
 * answers with its number on the reply stream, which the writer polls.</li>
 * <li>`--mode ipc` at `disk`: Aeron Archive records the stream, with each write flushed to the
 * device; the archive's recording position, read from the media driver's counters, acknowledges
 * every message whose end it has passed.</li>
 * <li>`--mode cluster` at `quorum`: the writer is a client of Aeron Cluster, of three members; the
 * clustered service decides each message once the cluster has committed it, and answers with its
 * number on the egress.</li>
 * </ul>
 *
 * <pre>
 * Main --mode ipc|udp|cluster --level none|disk|quorum --aeron DIR --version V
 *      [--channel CHANNEL --reply CHANNEL] [--ingress ENDPOINTS --egress CHANNEL]
 *      [--payload S] [--rate R] [--seconds T] [--warmup W] [--grace G] [--idle spin|default]
 * </pre>
 */
public final class Main {
    /** How long without an offer before a client of the cluster tells it that it is still there. */
    static final long KEEP_ALIVE_NS = TimeUnit.SECONDS.toNanos(1);

    private Main() {}

    public static void main(String[] argv) throws Exception {
        Args args = new Args(argv, Shape.OPTIONS, "version", "mode", "aeron", "channel", "reply", "ingress", "egress", "idle");
        Shape shape = Shape.of(args);
        String version = args.get("version", "unknown");
        String mode = args.need("mode");
        String dir = args.need("aeron");
        boolean runs = (mode.equals("ipc") && shape.level != Level.QUORUM)
                || (mode.equals("udp") && shape.level == Level.NONE)
                || (mode.equals("cluster") && shape.level == Level.QUORUM);
        if (!runs) {
            System.err.println("aeron: --mode " + mode + " does not run --level " + shape.level.label()
                    + " (see README.md)");
            System.exit(2);
        }
        System.out.println("aeron " + version + ": " + shape + ", mode " + mode + ", media driver in " + dir);
        byte[] bytes = Message.blank(shape.payload);
        UnsafeBuffer message = new UnsafeBuffer(bytes);
        long deadline = Setup.deadline();
        Run run;
        String transport;
        String own;
        try (Aeron aeron = Setup.connect(dir, deadline)) {
            if (mode.equals("cluster")) {
                run = cluster(shape, aeron, args.need("ingress"), args.need("egress"), bytes, message, deadline);
                transport = "udp";
                own = "mode=cluster members=3 ack=egress-reply";
            } else if (shape.level == Level.DISK) {
                run = archive(shape, aeron, args.need("channel"), bytes, message, deadline);
                transport = "ipc";
                own = "mode=archive ack=recording-position file_sync_level=1";
            } else {
                run = replies(shape, aeron, args.need("channel"), args.need("reply"), bytes, message, deadline);
                transport = mode;
                own = "mode=" + mode + " ack=reply-per-message";
            }
        }
        System.out.println(run.summary());
        System.out.println(run.line("aeron", version, shape.level.nodes(), transport, own + " idle=" + args.get("idle", "default")));
    }

    /** `none`: offer on the stream, take one answer for each message from the receiver. */
    static Run replies(Shape shape, Aeron aeron, String channel, String reply, byte[] bytes, UnsafeBuffer message,
            long deadline) throws InterruptedException {
        try (Subscription answers = aeron.addSubscription(reply, Setup.REPLY_STREAM);
                ExclusivePublication publication = aeron.addExclusivePublication(channel, Setup.STREAM)) {
            // The schedule starts once the receiver has both streams: none of it is lost to setup.
            Setup.await(deadline, "the receiver", () -> publication.isConnected() && answers.isConnected());
            System.out.println("connected: " + channel + " stream " + Setup.STREAM + ", answers on " + reply);
            Target target = new Target() {
                private Run current;
                private final FragmentHandler handler = (DirectBuffer buffer, int offset, int length, Header header) ->
                        current.acked(buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN), System.nanoTime());

                @Override
                public void started(Run run) {
                    current = run;
                }

                @Override
                public String send(long n) {
                    Message.number(bytes, 0, n);
                    long result;
                    do {
                        result = publication.offer(message, 0, bytes.length);
                    } while (result == Publication.ADMIN_ACTION);
                    return Setup.why(result);
                }

                @Override
                public void poll(Run run) {
                    // Takes every answer that has come, not only the first few: an answer left in
                    // the stream would have its wait counted as Aeron's.
                    for (int i = 0; i < Setup.POLLS; i++) {
                        if (answers.poll(handler, Setup.FRAGMENTS) < Setup.FRAGMENTS) {
                            break;
                        }
                    }
                }
            };
            return Writer.drive(shape, target);
        }
    }

    /**
     * `disk`: the archive records the stream; a message is acknowledged once the recording's
     * position, which the archive moves only after the write and its flush, has passed its end.
     */
    static Run archive(Shape shape, Aeron aeron, String channel, byte[] bytes, UnsafeBuffer message, long deadline)
            throws InterruptedException {
        AeronArchive.Context context = new AeronArchive.Context()
                .aeron(aeron)
                .controlRequestChannel("aeron:ipc")
                .controlRequestStreamId(Setup.ARCHIVE_CONTROL_STREAM)
                .controlResponseChannel("aeron:ipc");
        try (AeronArchive archive = Setup.retry(deadline, "the archive", () -> AeronArchive.connect(context.clone()))) {
            archive.startRecording(channel, Setup.STREAM, SourceLocation.LOCAL);
            try (ExclusivePublication publication = aeron.addExclusivePublication(channel, Setup.STREAM)) {
                CountersReader counters = aeron.countersReader();
                int[] recording = {CountersReader.NULL_COUNTER_ID};
                Setup.await(deadline, "the recording", () -> {
                    recording[0] = RecordingPos.findCounterIdBySession(counters, publication.sessionId());
                    return publication.isConnected() && recording[0] != CountersReader.NULL_COUNTER_ID;
                });
                int counter = recording[0];
                System.out.println("recording: " + channel + " stream " + Setup.STREAM + ", session "
                        + publication.sessionId() + ", position counter " + counter);
                Pending pending = new Pending();
                Target target = new Target() {
                    @Override
                    public String send(long n) {
                        Message.number(bytes, 0, n);
                        long result;
                        do {
                            result = publication.offer(message, 0, bytes.length);
                        } while (result == Publication.ADMIN_ACTION);
                        if (result > 0) {
                            // The offer's answer is the stream's position at the end of the message.
                            pending.add(n, result);
                        }
                        return Setup.why(result);
                    }

                    @Override
                    public void poll(Run run) {
                        long recorded = counters.getCounterValue(counter);
                        long now = System.nanoTime();
                        while (!pending.isEmpty() && pending.firstEnd() <= recorded) {
                            run.acked(pending.firstNumber(), now);
                            pending.removeFirst();
                        }
                    }
                };
                Run run = Writer.drive(shape, target);
                archive.stopRecording(publication);
                return run;
            }
        }
    }

    /** `quorum`: a client of the cluster; the service answers each message on the egress. */
    static Run cluster(Shape shape, Aeron aeron, String ingress, String egress, byte[] bytes, UnsafeBuffer message,
            long deadline) throws InterruptedException {
        Run[] current = new Run[1];
        EgressListener listener = new EgressListener() {
            @Override
            public void onMessage(long clusterSessionId, long timestamp, DirectBuffer buffer, int offset, int length,
                    Header header) {
                current[0].acked(buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN), System.nanoTime());
            }
        };
        try (AeronCluster cluster = Setup.retry(deadline, "the cluster's leader", () -> AeronCluster.connect(
                new AeronCluster.Context()
                        .aeron(aeron)
                        .ownsAeronClient(false)
                        .egressListener(listener)
                        .egressChannel(egress)
                        .ingressChannel("aeron:udp")
                        .ingressEndpoints(ingress)))) {
            System.out.println("connected to the cluster: session " + cluster.clusterSessionId() + ", leader member "
                    + cluster.leaderMemberId());
            Target target = new Target() {
                private long lastOffer = System.nanoTime();

                @Override
                public void started(Run run) {
                    current[0] = run;
                }

                @Override
                public String send(long n) {
                    Message.number(bytes, 0, n);
                    long result;
                    do {
                        result = cluster.offer(message, 0, bytes.length);
                    } while (result == Publication.ADMIN_ACTION);
                    lastOffer = System.nanoTime();
                    return Setup.why(result);
                }

                @Override
                public void poll(Run run) {
                    for (int i = 0; i < Setup.POLLS; i++) {
                        if (cluster.pollEgress() == 0) {
                            break;
                        }
                    }
                    // In the grace, with nothing left to send, the session is kept open.
                    long now = System.nanoTime();
                    if (now - lastOffer > KEEP_ALIVE_NS && cluster.sendKeepAlive()) {
                        lastOffer = now;
                    }
                }
            };
            return Writer.drive(shape, target);
        }
    }

    /** The messages the archive has not yet acknowledged, in order: each one's number and end. */
    static final class Pending {
        private long[] numbers = new long[1 << 16];
        private long[] ends = new long[1 << 16];
        private int head;
        private int size;

        boolean isEmpty() {
            return size == 0;
        }

        void add(long n, long end) {
            if (size == numbers.length) {
                grow();
            }
            int at = (head + size) & (numbers.length - 1);
            numbers[at] = n;
            ends[at] = end;
            size++;
        }

        long firstNumber() {
            return numbers[head];
        }

        long firstEnd() {
            return ends[head];
        }

        void removeFirst() {
            head = (head + 1) & (numbers.length - 1);
            size--;
        }

        private void grow() {
            long[] moreNumbers = new long[numbers.length * 2];
            long[] moreEnds = new long[ends.length * 2];
            for (int i = 0; i < size; i++) {
                int at = (head + i) & (numbers.length - 1);
                moreNumbers[i] = numbers[at];
                moreEnds[i] = ends[at];
            }
            numbers = moreNumbers;
            ends = moreEnds;
            head = 0;
        }
    }
}
