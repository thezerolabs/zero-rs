package compare.redpanda;

import compare.common.Args;
import compare.common.Level;
import compare.common.Message;
import compare.common.Run;
import compare.common.Shape;
import compare.common.Target;
import compare.common.Writer;
import java.time.Duration;
import java.util.List;
import java.util.Properties;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.admin.TopicDescription;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartitionInfo;
import org.apache.kafka.common.serialization.ByteArraySerializer;

/**
 * The load on Redpanda, through the Apache Kafka Java client: the writer sends each message to
 * partition 0 of one topic, and the producer's callback for that record is its acknowledgement.
 * `none` is `acks=1` on one broker, `disk` is `acks=all` on one broker, and `quorum` is `acks=all`
 * on a topic with three replicas on three brokers.
 *
 * <pre>
 * Main --level none|disk|quorum --brokers HOST:PORT,... [--payload S] [--rate R] [--seconds T]
 *      [--warmup W] [--grace G] --version V --client V
 * </pre>
 */
public final class Main {
    /** The one topic, with one partition. */
    static final String TOPIC = "compare";
    /** How long the brokers have to form their cluster and give the partition a leader. */
    static final long SETUP_SECONDS = 180;

    private Main() {}

    public static void main(String[] argv) throws Exception {
        Args args = new Args(argv, Shape.OPTIONS, "version", "client", "brokers");
        Shape shape = Shape.of(args);
        String version = args.get("version", "unknown");
        String client = args.get("client", "unknown");
        String brokers = args.need("brokers");
        int replicas = shape.level.nodes();
        String acks = shape.level == Level.NONE ? "1" : "all";
        System.out.println("redpanda " + version + ", kafka-clients " + client + ": " + shape + ", brokers "
                + brokers + ", acks=" + acks + ", " + replicas + " replicas");

        makeTopic(brokers, replicas);

        Properties config = new Properties();
        config.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, brokers);
        config.put(ProducerConfig.ACKS_CONFIG, acks);
        config.put(ProducerConfig.COMPRESSION_TYPE_CONFIG, "none");
        boolean idempotent = acks.equals("all");
        // The client keeps the order of a stream with idempotence, which needs acks=all. Without it,
        // a retried batch can land after one sent later; with no retries, a batch that fails is
        // refused, and what is acknowledged is still in order.
        config.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, Boolean.toString(idempotent));
        String retries = idempotent ? "default" : "0";
        if (!idempotent) {
            config.put(ProducerConfig.RETRIES_CONFIG, "0");
        }
        config.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class.getName());
        config.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class.getName());
        KafkaProducer<byte[], byte[]> producer = new KafkaProducer<>(config);
        Run run;
        try {
            // The partition's leader is known before the schedule starts.
            producer.partitionsFor(TOPIC);
            Target target = new Target() {
                private volatile Run current;

                @Override
                public void started(Run run) {
                    current = run;
                }

                @Override
                public String send(long n) {
                    Run r = current;
                    ProducerRecord<byte[], byte[]> record =
                            new ProducerRecord<>(TOPIC, 0, null, Message.make(n, shape.payload));
                    // send() blocks while the producer's buffer is full: the writer is blocked.
                    // The callback runs on the producer's own thread, once for this record.
                    producer.send(record, (metadata, failure) -> {
                        if (failure == null) {
                            r.acked(n, System.nanoTime());
                        } else {
                            r.refused(n, failure.getClass().getSimpleName());
                        }
                    });
                    return null;
                }

                @Override
                public void poll(Run run) {
                    // The producer's thread takes each acknowledgement and calls back.
                }
            };
            run = Writer.drive(shape, target);
        } finally {
            producer.close(Duration.ofSeconds(10));
        }
        System.out.println(run.summary());
        System.out.println(run.line("redpanda", version, replicas, "tcp",
                "acks=" + acks + " replicas=" + replicas + " client=kafka-clients-" + client
                        + " compression=none idempotence=" + idempotent + " retries=" + retries));
    }

    /**
     * Makes the topic, with one partition and `replicas` replicas, once every broker is in the
     * cluster, and waits until its partition has a leader and every replica in sync.
     */
    static void makeTopic(String brokers, int replicas) throws Exception {
        Properties config = new Properties();
        config.put(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, brokers);
        long until = System.nanoTime() + Duration.ofSeconds(SETUP_SECONDS).toNanos();
        try (Admin admin = Admin.create(config)) {
            while (true) {
                try {
                    if (admin.describeCluster().nodes().get().size() >= replicas) {
                        break;
                    }
                } catch (Exception e) {
                    // Not up yet.
                }
                giveUpAfter(until, "the brokers did not form a cluster of " + replicas);
                Thread.sleep(500);
            }
            admin.createTopics(List.of(new NewTopic(TOPIC, 1, (short) replicas))).all().get();
            while (true) {
                try {
                    TopicDescription topic = admin.describeTopics(List.of(TOPIC)).allTopicNames().get().get(TOPIC);
                    TopicPartitionInfo partition = topic.partitions().get(0);
                    if (partition.leader() != null && partition.isr().size() == replicas) {
                        System.out.println("topic " + TOPIC + ": leader " + partition.leader().id() + ", in sync "
                                + partition.isr().size() + " of " + replicas);
                        return;
                    }
                } catch (Exception e) {
                    // Not there yet.
                }
                giveUpAfter(until, "the topic's partition had no leader with every replica in sync");
                Thread.sleep(500);
            }
        }
    }

    private static void giveUpAfter(long until, String what) {
        if (System.nanoTime() - until > 0) {
            throw new IllegalStateException(what + " within " + SETUP_SECONDS + " s");
        }
    }
}
