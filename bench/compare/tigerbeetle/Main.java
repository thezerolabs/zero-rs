package compare.tigerbeetle;

import com.tigerbeetle.AccountBatch;
import com.tigerbeetle.Client;
import com.tigerbeetle.CreateAccountResultBatch;
import com.tigerbeetle.CreateTransferResultBatch;
import com.tigerbeetle.TransferBatch;
import com.tigerbeetle.UInt128;
import compare.common.Args;
import compare.common.Level;
import compare.common.Message;
import compare.common.Run;
import compare.common.Shape;
import compare.common.Target;
import compare.common.Writer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.TimeUnit;

/**
 * The load on TigerBeetle, at `disk` (one replica) and `quorum` (three): each message is one
 * request that creates one transfer of 1 from the writer's account to the stream's account, with
 * the message in the transfer's user data, and the completion of that request is its
 * acknowledgement. The stream's account is the counter of the decide step, in TigerBeetle's own
 * terms: each transfer adds 1 to its credits, and the transfer, with the message, is kept.
 *
 * <pre>
 * Main --level disk|quorum --addresses HOST:PORT,... [--payload S] [--rate R] [--seconds T]
 *      [--warmup W] [--grace G] --version V
 * </pre>
 */
public final class Main {
    /** The bytes of a transfer's user data: `user_data_128`, `user_data_64` and `user_data_32`. */
    static final int USER_DATA = 16 + 8 + 4;
    /** The ledger and code of the accounts and transfers: any number but 0. */
    static final int LEDGER = 1;
    static final int CODE = 1;
    /** The account every transfer debits, and the stream's account, which every transfer credits. */
    static final long WRITER = 1;
    static final long STREAM = 2;
    /** How long the replicas have to start and answer the first request. */
    static final long SETUP_SECONDS = 180;

    private Main() {}

    public static void main(String[] argv) throws Exception {
        Args args = new Args(argv, Shape.OPTIONS, "version", "addresses");
        Shape shape = Shape.of(args);
        if (shape.level == Level.NONE) {
            System.err.println("tigerbeetle: --level none: a request is answered only once it is durable (see README.md)");
            System.exit(2);
        }
        if (shape.payload > USER_DATA) {
            System.err.println("tigerbeetle: --payload " + shape.payload + ": a transfer carries " + USER_DATA
                    + " bytes of user data (see README.md)");
            System.exit(2);
        }
        String version = args.get("version", "unknown");
        String[] addresses = args.need("addresses").split(",");
        int replicas = shape.level.nodes();
        System.out.println("tigerbeetle " + version + ": " + shape + ", " + replicas + " replicas at "
                + String.join(",", addresses));

        Run run;
        try (Client client = new Client(UInt128.asBytes(0), addresses)) {
            makeAccounts(client);
            Target target = new Target() {
                private volatile Run current;

                @Override
                public void started(Run run) {
                    current = run;
                }

                @Override
                public String send(long n) {
                    Run r = current;
                    ByteBuffer data = ByteBuffer.allocate(USER_DATA).order(ByteOrder.LITTLE_ENDIAN);
                    data.put(Message.make(n, shape.payload));
                    TransferBatch transfer = new TransferBatch(1);
                    transfer.add();
                    transfer.setId(n + 1, 0);
                    transfer.setDebitAccountId(WRITER);
                    transfer.setCreditAccountId(STREAM);
                    transfer.setAmount(1);
                    transfer.setLedger(LEDGER);
                    transfer.setCode(CODE);
                    transfer.setUserData128(data.getLong(0), data.getLong(8));
                    transfer.setUserData64(data.getLong(16));
                    transfer.setUserData32(data.getInt(24));
                    // One request for each message. Its future completes on the client's thread
                    // once the cluster has answered it; an empty result is a transfer created.
                    client.createTransfersAsync(transfer).whenComplete((results, failure) -> {
                        if (failure != null) {
                            r.refused(n, failure.getClass().getSimpleName());
                        } else if (results.getLength() == 0) {
                            r.acked(n, System.nanoTime());
                        } else {
                            results.next();
                            r.refused(n, results.getResult().name());
                        }
                    });
                    return null;
                }

                @Override
                public void poll(Run run) {
                    // The client's thread completes each request's future, which acknowledges it.
                }
            };
            run = Writer.drive(shape, target);
        }
        System.out.println(run.summary());
        System.out.println(run.line("tigerbeetle", version, replicas, "tcp",
                "replicas=" + replicas + " transfers_per_request=1 user_data=" + USER_DATA));
    }

    /** Makes the two accounts, once the cluster answers, and fails unless both are made. */
    static void makeAccounts(Client client) throws Exception {
        AccountBatch accounts = new AccountBatch(2);
        for (long id : new long[] {WRITER, STREAM}) {
            accounts.add();
            accounts.setId(id, 0);
            accounts.setLedger(LEDGER);
            accounts.setCode(CODE);
        }
        CreateAccountResultBatch results =
                client.createAccountsAsync(accounts).get(SETUP_SECONDS, TimeUnit.SECONDS);
        if (results.getLength() != 0) {
            results.next();
            throw new IllegalStateException("the accounts were not made: " + results.getResult());
        }
        System.out.println("accounts " + WRITER + " and " + STREAM + " made");
    }
}
