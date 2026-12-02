package compare.aeron;

import compare.common.Args;
import compare.common.Decide;
import io.aeron.ExclusivePublication;
import io.aeron.Image;
import io.aeron.Publication;
import io.aeron.archive.Archive;
import io.aeron.archive.client.AeronArchive;
import io.aeron.cluster.ClusteredMediaDriver;
import io.aeron.cluster.ConsensusModule;
import io.aeron.cluster.codecs.CloseReason;
import io.aeron.cluster.service.ClientSession;
import io.aeron.cluster.service.Cluster;
import io.aeron.cluster.service.ClusteredService;
import io.aeron.cluster.service.ClusteredServiceContainer;
import io.aeron.driver.MediaDriver;
import io.aeron.logbuffer.Header;
import java.io.File;
import java.nio.ByteOrder;
import org.agrona.DirectBuffer;
import org.agrona.SystemUtil;
import org.agrona.concurrent.BusySpinIdleStrategy;
import org.agrona.concurrent.ShutdownSignalBarrier;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * One member of the Aeron Cluster of the `quorum` runs, in a process of its own: its media driver,
 * its archive (which keeps the cluster's log, each write flushed to the device), its consensus
 * module, and the clustered service, which runs the decide step on each message the cluster has
 * committed and answers the client with the message's number. It runs until it is stopped.
 *
 * <pre>
 * Member --member I --members MEMBERS --log-control HOST:PORT --archive-control HOST:PORT --aeron DIR --data DIR
 *        --properties FILE --spin yes|no
 * </pre>
 *
 * `MEMBERS` is the cluster's members in Aeron's form: for each, `id,ingress,consensus,log,catchup,archive`
 * (each an endpoint), separated by `|`. `FILE` holds Aeron settings, loaded as system properties
 * before any context is made, so that the media driver and the archive take them as their
 * defaults: `low-latency.properties` when the run gives the members cores of their own, with
 * `--spin yes`, which has the consensus module and the service spin too; else nothing.
 */
public final class Member {
    private Member() {}

    public static void main(String[] argv) {
        Args args = new Args(argv, new String[0], "member", "members", "log-control", "archive-control", "aeron",
                "data", "properties", "spin");
        SystemUtil.loadPropertiesFiles(new String[] {args.need("properties")});
        boolean spin = args.need("spin").equals("yes");
        int member = (int) args.whole("member", -1);
        String members = args.need("members");
        String aeronDir = args.need("aeron");
        File data = new File(args.need("data"));
        System.out.println("member " + member + " of " + members + ", data in " + data + ", media driver in "
                + aeronDir);

        MediaDriver.Context driver = new MediaDriver.Context()
                .aeronDirectoryName(aeronDir)
                .dirDeleteOnStart(true)
                .dirDeleteOnShutdown(true);
        // The cluster's log is the archive's recording of it: each write to it is flushed to the
        // device (1: the data; the catalog too), and its position moves only after the flush.
        Archive.Context archive = new Archive.Context()
                .aeronDirectoryName(aeronDir)
                .archiveDir(new File(data, "archive"))
                .controlChannel("aeron:udp?endpoint=" + args.need("archive-control"))
                .localControlChannel("aeron:ipc")
                .localControlStreamId(Setup.ARCHIVE_CONTROL_STREAM)
                .replicationChannel("aeron:udp?endpoint=127.0.0.1:0")
                .recordingEventsEnabled(false)
                .fileSyncLevel(1)
                .catalogFileSyncLevel(1);
        AeronArchive.Context archiveClient = new AeronArchive.Context()
                .aeronDirectoryName(aeronDir)
                .controlRequestChannel("aeron:ipc")
                .controlRequestStreamId(Setup.ARCHIVE_CONTROL_STREAM)
                .controlResponseChannel("aeron:ipc");
        // One cluster folder for the consensus module and the service, as Aeron's cluster samples have it:
        // their mark files and the cluster's recording log lie together there, where ClusterTool reads them.
        File clusterDir = new File(data, "cluster");
        ConsensusModule.Context consensus = new ConsensusModule.Context()
                .clusterMemberId(member)
                .clusterMembers(members)
                .clusterDir(clusterDir)
                .ingressChannel("aeron:udp")
                .logChannel("aeron:udp?control-mode=manual|control=" + args.need("log-control"))
                .replicationChannel("aeron:udp?endpoint=127.0.0.1:0")
                .fileSyncLevel(1)
                .archiveContext(archiveClient.clone());
        ClusteredServiceContainer.Context service = new ClusteredServiceContainer.Context()
                .aeronDirectoryName(aeronDir)
                .clusterDir(clusterDir)
                .archiveContext(archiveClient.clone())
                .clusteredService(new DecideService());
        if (spin) {
            consensus.idleStrategySupplier(BusySpinIdleStrategy::new);
            service.idleStrategySupplier(BusySpinIdleStrategy::new);
        }

        try (ClusteredMediaDriver node = ClusteredMediaDriver.launch(driver, archive, consensus);
                ClusteredServiceContainer container = ClusteredServiceContainer.launch(service)) {
            System.out.println("member " + member + ": started");
            new ShutdownSignalBarrier().await();
            System.out.println("member " + member + ": stopping");
        }
    }

    /** The clustered service: the decide step on each committed message, and one answer for it. */
    static final class DecideService implements ClusteredService {
        private final Decide decide = new Decide();
        private final UnsafeBuffer answer = new UnsafeBuffer(new byte[8]);
        private Cluster cluster;

        @Override
        public void onStart(Cluster cluster, Image snapshotImage) {
            this.cluster = cluster;
        }

        @Override
        public void onSessionOpen(ClientSession session, long timestamp) {}

        @Override
        public void onSessionClose(ClientSession session, long timestamp, CloseReason closeReason) {}

        @Override
        public void onSessionMessage(ClientSession session, long timestamp, DirectBuffer buffer, int offset, int length,
                Header header) {
            int at = decide.decide(length);
            buffer.getBytes(offset, decide.kept(), at, length);
            answer.putLong(0, buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN), ByteOrder.LITTLE_ENDIAN);
            // Every answer is sent: while the egress is full, the service waits for it. On a
            // follower the offer is a stand-in that succeeds; only the leader answers.
            while (true) {
                long result = session.offer(answer, 0, 8);
                if (result > 0 || (result != Publication.BACK_PRESSURED && result != Publication.ADMIN_ACTION)) {
                    break;
                }
                cluster.idleStrategy().idle();
            }
        }

        @Override
        public void onTimerEvent(long correlationId, long timestamp) {}

        @Override
        public void onTakeSnapshot(ExclusivePublication snapshotPublication) {}

        @Override
        public void onRoleChange(Cluster.Role newRole) {
            System.out.println("role: " + newRole);
        }

        @Override
        public void onTerminate(Cluster cluster) {}
    }
}
