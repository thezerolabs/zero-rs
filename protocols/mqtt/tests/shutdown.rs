//! Graceful shutdown of the MQTT 3.1.1 carrier: stops reading new packets,
//! delivers `PUBACK` for QoS 1 publishes already in flight, and closes cleanly.

mod support;

use support::{Harness, Tail, encoded, publish1};
use zero_rs_mqtt::MqttConfig;
use zero_rs_mqtt::codec::Packet;
use zr_gateway::{Carrier, StreamId};

fn stop(h: &mut Harness) -> bool {
    h.carrier.shutdown(&mut h.server, &mut h.gateway, h.now)
}

#[test]
fn shutdown_drains_in_flight_qos1_publishes_and_stops_reading_new_ones() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish1("c/pay/acct-1", 1, "first"));
    h.send(&publish1("c/pay/acct-1", 2, "second"));
    assert!(stop(&mut h));
    assert!(!h.carrier.is_done());
    assert!(stop(&mut h));

    // A later publish written after shutdown must not be submitted to the gateway.
    h.client.write_all(
        StreamId::SINGLE,
        &encoded(&publish1("c/pay/acct-1", 3, "late")),
    );
    h.drive();
    let answered = h.answer_all();
    assert_eq!(answered.len(), 2);

    assert_eq!(
        h.packets(),
        vec![
            Packet::Puback { packet_id: 1 },
            Packet::Puback { packet_id: 2 },
        ]
    );
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
}

#[test]
fn shutdown_while_idle_or_before_connect_closes_cleanly() {
    let mut idle = Harness::connected(MqttConfig::default());
    assert!(stop(&mut idle));
    assert_eq!(idle.tail(), Tail::Ended);
    assert!(idle.carrier.is_done());

    let mut fresh = Harness::new(MqttConfig::default());
    assert!(stop(&mut fresh));
    assert_eq!(fresh.tail(), Tail::Ended);
    assert!(fresh.carrier.is_done());
}
