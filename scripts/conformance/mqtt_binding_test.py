"""Binding-aware MQTT 3.1.1 conformance tests for the plain binding.

Exercises `c/<name>/<key>`, `c/<name>/<key>/<idem>`, `s/<name>/<key>`, and
`t/<key>` against a live server configured by `CONF_HOST` and `CONF_MQTT_PORT`.

Prefers `paho.mqtt.client` (1.x or 2.x) when installed, and falls back to
Eclipse Paho's `mqtt.clients.V311` when `CONFORMANCE_PAHO_TESTING/interoperability`
is on `sys.path`.
"""

import os
import queue
import socket
import struct
import sys
import threading
import time
import unittest
import uuid


HOST = os.environ.get("CONF_HOST", "127.0.0.1")
PORT = int(os.environ.get("CONF_MQTT_PORT", "1883"))


def _detect_backend():
    try:
        import paho.mqtt.client as paho_client  # type: ignore

        try:
            import importlib.metadata

            ver = importlib.metadata.version("paho-mqtt")
        except Exception:
            ver = "unknown"
        return ("paho-mqtt", ver, paho_client)
    except ImportError:
        pass
    paho_dir = os.environ.get("CONFORMANCE_PAHO_TESTING", "")
    interop = os.path.join(paho_dir, "interoperability") if paho_dir else ""
    if interop and os.path.isdir(interop) and interop not in sys.path:
        sys.path.insert(0, interop)
    try:
        import mqtt.clients.V311 as v311_client  # type: ignore

        return ("paho.mqtt.testing-v311", "V311", v311_client)
    except ImportError as exc:
        raise RuntimeError(
            "Neither paho-mqtt nor paho.mqtt.testing (mqtt.clients.V311) is available"
        ) from exc


BACKEND_NAME, BACKEND_VERSION, BACKEND_MOD = _detect_backend()


def _enc_str(text):
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    return struct.pack("!H", len(raw)) + raw


def _enc_rem_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            return bytes(out)


def _recv_exact(sock, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_packet(sock):
    first = _recv_exact(sock, 1)
    if first is None:
        return None
    header = first[0]
    mult = 1
    rem = 0
    while True:
        nxt = _recv_exact(sock, 1)
        if nxt is None:
            return None
        digit = nxt[0]
        rem += (digit & 0x7F) * mult
        if (digit & 0x80) == 0:
            break
        mult *= 128
    body = _recv_exact(sock, rem) if rem else b""
    if body is None:
        return None
    return header, body


def _raw_connect(host, port, client_id, clean_session=True, keepalive=30, username=None, password=None, timeout=5.0):
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    flags = 0
    if clean_session:
        flags |= 0x02
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    var = _enc_str("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive)
    payload = _enc_str(client_id)
    if username is not None:
        payload += _enc_str(username)
    if password is not None:
        payload += _enc_str(password)
    body = var + payload
    sock.sendall(bytes([0x10]) + _enc_rem_len(len(body)) + body)
    pkt = _read_packet(sock)
    if pkt is None:
        sock.close()
        raise AssertionError("Connection closed before CONNACK")
    hdr, cbody = pkt
    if (hdr >> 4) != 2 or len(cbody) != 2:
        sock.close()
        raise AssertionError("Unexpected CONNACK: (%#x, %r)" % (hdr, cbody))
    session_present = bool(cbody[0] & 0x01)
    rc = cbody[1]
    return sock, rc, session_present


def _raw_subscribe(sock, mid, topic, qos=1):
    body = struct.pack("!H", mid) + _enc_str(topic) + bytes([qos])
    sock.sendall(bytes([0x82]) + _enc_rem_len(len(body)) + body)
    pkt = _read_packet(sock)
    if pkt is None:
        raise AssertionError("Connection closed before SUBACK")
    hdr, sbody = pkt
    if (hdr >> 4) != 9 or len(sbody) < 3:
        raise AssertionError("Unexpected SUBACK: (%#x, %r)" % (hdr, sbody))
    return sbody[2]


def _raw_publish(sock, topic, payload, qos=0, mid=None):
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    hdr = 0x30 | ((qos & 0x03) << 1)
    body = _enc_str(topic)
    if qos > 0:
        body += struct.pack("!H", mid or 1)
    body += data
    sock.sendall(bytes([hdr]) + _enc_rem_len(len(body)) + body)
    if qos == 1:
        while True:
            pkt = _read_packet(sock)
            if pkt is None:
                raise AssertionError("Connection closed before PUBACK")
            phdr, pbody = pkt
            if (phdr >> 4) == 4 and struct.unpack("!H", pbody[:2])[0] == (mid or 1):
                return True
    return True


def _raw_recv_publish(sock):
    while True:
        pkt = _read_packet(sock)
        if pkt is None:
            raise AssertionError("Connection closed before PUBLISH")
        hdr, body = pkt
        if (hdr >> 4) != 3:
            continue
        qos = (hdr >> 1) & 0x03
        tlen = struct.unpack("!H", body[:2])[0]
        topic = body[2 : 2 + tlen].decode("utf-8", "replace")
        pos = 2 + tlen
        mid = None
        if qos > 0:
            mid = struct.unpack("!H", body[pos : pos + 2])[0]
            pos += 2
        payload = body[pos:]
        return topic, payload, qos, mid


class _PahoMqttAdapter:
    def __init__(self, client_id, clean_session=True, username=None, password=None):
        self.client_id = client_id
        self.clean_session = clean_session
        self.username = username
        self.password = password
        self._conn_event = threading.Event()
        self._conn_result = (None, False)
        self._sub_lock = threading.Lock()
        self._sub_waiters = {}
        self._unsub_waiters = {}
        self._pub_waiters = {}
        self._messages = queue.Queue()
        self._mid_seq = 0
        if hasattr(BACKEND_MOD, "CallbackAPIVersion"):
            self._client = BACKEND_MOD.Client(
                callback_api_version=BACKEND_MOD.CallbackAPIVersion.VERSION2,
                client_id=client_id,
                clean_session=clean_session,
                protocol=BACKEND_MOD.MQTTv311,
            )
            self._v2 = True
        else:
            self._client = BACKEND_MOD.Client(
                client_id=client_id,
                clean_session=clean_session,
                protocol=BACKEND_MOD.MQTTv311,
            )
            self._v2 = False
        if username is not None or password is not None:
            self._client.username_pw_set(username=username, password=password)
        self._client.on_connect = self._on_connect
        self._client.on_subscribe = self._on_subscribe
        self._client.on_unsubscribe = self._on_unsubscribe
        self._client.on_publish = self._on_publish
        self._client.on_message = self._on_message

    def _on_connect(self, *args):
        if self._v2:
            flags = args[2]
            rc = args[3]
            rc_val = int(rc.value) if hasattr(rc, "value") else int(rc)
        else:
            flags = args[2]
            rc_val = int(args[3])
        sp = bool(flags.get("session present", 0) if isinstance(flags, dict) else getattr(flags, "session_present", False))
        self._conn_result = (rc_val, sp)
        self._conn_event.set()

    def _on_subscribe(self, *args):
        mid = args[2]
        granted = args[3]
        first = granted[0] if granted else None
        if hasattr(first, "value"):
            code = int(first.value)
        else:
            code = int(first)
        with self._sub_lock:
            waiter = self._sub_waiters.get(mid)
        if waiter is not None:
            waiter[0] = code
            waiter[1].set()

    def _on_unsubscribe(self, *args):
        mid = args[2]
        with self._sub_lock:
            ev = self._unsub_waiters.get(mid)
        if ev is not None:
            ev.set()

    def _on_publish(self, *args):
        mid = args[2]
        with self._sub_lock:
            ev = self._pub_waiters.get(mid)
        if ev is not None:
            ev.set()

    def _on_message(self, _client, _userdata, msg):
        self._messages.put((msg.topic, bytes(msg.payload), msg.qos, bool(msg.dup)))

    def connect(self, host, port, keepalive=30, timeout=5.0):
        self._conn_event.clear()
        self._client.connect(host, port, keepalive=keepalive)
        self._client.loop_start()
        if not self._conn_event.wait(timeout):
            self._client.loop_stop()
            raise AssertionError("Timed out waiting for CONNACK")
        return self._conn_result

    def subscribe(self, topic, qos=1, timeout=5.0):
        ev = threading.Event()
        slot = [None, ev]
        res, mid = self._client.subscribe(topic, qos=qos)
        if res != 0:
            raise AssertionError("subscribe failed with rc=%r" % (res,))
        with self._sub_lock:
            self._sub_waiters[mid] = slot
        if not ev.wait(timeout):
            raise AssertionError("Timed out waiting for SUBACK for %s" % topic)
        return slot[0]

    def unsubscribe(self, topic, timeout=5.0):
        ev = threading.Event()
        res, mid = self._client.unsubscribe(topic)
        if res != 0:
            raise AssertionError("unsubscribe failed with rc=%r" % (res,))
        with self._sub_lock:
            self._unsub_waiters[mid] = ev
        if not ev.wait(timeout):
            raise AssertionError("Timed out waiting for UNSUBACK for %s" % topic)
        return True

    def publish(self, topic, payload, qos=0, timeout=5.0):
        data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        info = self._client.publish(topic, payload=data, qos=qos)
        if qos == 1:
            info.wait_for_publish(timeout=timeout)
            if not info.is_published():
                raise AssertionError("Timed out waiting for PUBACK on %s" % topic)
        return True

    def wait_message(self, predicate=None, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("Timed out waiting for matching PUBLISH")
            try:
                msg = self._messages.get(timeout=rem)
            except queue.Empty as exc:
                raise AssertionError("Timed out waiting for matching PUBLISH") from exc
            if predicate is None or predicate(msg):
                return msg

    def expect_no_message(self, predicate, wait=0.4):
        deadline = time.monotonic() + wait
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return
            try:
                msg = self._messages.get(timeout=rem)
            except queue.Empty:
                return
            if predicate(msg):
                raise AssertionError("Unexpected message received: %r" % (msg,))

    def close(self, send_disconnect=True):
        try:
            if send_disconnect:
                self._client.disconnect()
        except Exception:
            pass
        try:
            self._client.loop_stop()
        except Exception:
            pass


class _TestingV311Callback:
    def __init__(self, messages):
        self._messages = messages
        self.cond = threading.Condition()
        self.sub_acks = {}
        self.unsub_acks = set()
        self.pub_acks = set()
        self.closed = False

    def connectionLost(self, _cause):
        with self.cond:
            self.closed = True
            self.cond.notify_all()

    def publishArrived(self, topicName, payload, qos, retained, msgid):
        self._messages.put((topicName, bytes(payload), qos, False))
        return True

    def published(self, msgid):
        with self.cond:
            self.pub_acks.add(int(msgid))
            self.cond.notify_all()

    def subscribed(self, msgid, data):
        with self.cond:
            self.sub_acks[int(msgid)] = data
            self.cond.notify_all()

    def unsubscribed(self, msgid):
        with self.cond:
            self.unsub_acks.add(int(msgid))
            self.cond.notify_all()


class _TestingV311Adapter:
    def __init__(self, client_id, clean_session=True, username=None, password=None):
        self.client_id = client_id
        self.clean_session = clean_session
        self.username = username
        self.password = password
        self._messages = queue.Queue()
        self._cb = _TestingV311Callback(self._messages)
        self._client = BACKEND_MOD.Client(client_id)
        self._client.registerCallback(self._cb)

    def connect(self, host, port, keepalive=30, timeout=5.0):
        with self._cb.cond:
            self._cb.closed = False
        kwargs = {
            "host": host,
            "port": port,
            "cleansession": self.clean_session,
            "keepalive": keepalive,
        }
        if self.username is not None:
            kwargs["username"] = self.username
        if self.password is not None:
            kwargs["password"] = (
                self.password.encode("utf-8")
                if isinstance(self.password, str)
                else bytes(self.password)
            )
        connack = self._client.connect(**kwargs)
        if hasattr(connack, "returnCode"):
            rc = int(connack.returnCode)
            if hasattr(connack, "flags"):
                sp = bool(int(connack.flags) & 0x01)
            else:
                sp = bool(getattr(connack, "sessionPresent", False))
        else:
            last = getattr(self._client, "connack", None)
            rc = int(getattr(last, "returnCode", 0)) if last is not None else 0
            if last is not None and hasattr(last, "flags"):
                sp = bool(int(last.flags) & 0x01)
            else:
                sp = bool(getattr(last, "sessionPresent", False)) if last is not None else False
        return rc, sp

    def subscribe(self, topic, qos=1, timeout=5.0):
        resp = self._client.subscribe([topic], [qos])
        if isinstance(resp, int):
            deadline = time.monotonic() + timeout
            with self._cb.cond:
                while resp not in self._cb.sub_acks and not self._cb.closed:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AssertionError("Timed out waiting for SUBACK for %s" % topic)
                    self._cb.cond.wait(rem)
                if resp not in self._cb.sub_acks:
                    raise AssertionError("Connection closed waiting for SUBACK for %s" % topic)
                data = self._cb.sub_acks.pop(resp)
            if data:
                return int(data[0])
            return qos
        if isinstance(resp, tuple) and len(resp) >= 2:
            codes = resp[1]
            if isinstance(codes, (list, tuple)) and codes:
                return int(codes[0])
        if hasattr(resp, "data") and resp.data:
            return int(resp.data[0])
        if isinstance(resp, (list, tuple)) and resp:
            return int(resp[0])
        return qos

    def unsubscribe(self, topic, timeout=5.0):
        resp = self._client.unsubscribe([topic])
        if isinstance(resp, int):
            deadline = time.monotonic() + timeout
            with self._cb.cond:
                while resp not in self._cb.unsub_acks and not self._cb.closed:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AssertionError("Timed out waiting for UNSUBACK for %s" % topic)
                    self._cb.cond.wait(rem)
                if resp not in self._cb.unsub_acks:
                    raise AssertionError("Connection closed waiting for UNSUBACK for %s" % topic)
                self._cb.unsub_acks.discard(resp)
        return True

    def publish(self, topic, payload, qos=0, timeout=5.0):
        data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        resp = self._client.publish(topic, data, qos=qos, retained=False)
        if qos == 1 and isinstance(resp, int):
            deadline = time.monotonic() + timeout
            with self._cb.cond:
                while resp not in self._cb.pub_acks and not self._cb.closed:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AssertionError("Timed out waiting for PUBACK on %s" % topic)
                    self._cb.cond.wait(rem)
                if resp not in self._cb.pub_acks:
                    raise AssertionError("Connection closed waiting for PUBACK on %s" % topic)
                self._cb.pub_acks.discard(resp)
        return True

    def wait_message(self, predicate=None, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("Timed out waiting for matching PUBLISH")
            try:
                msg = self._messages.get(timeout=rem)
            except queue.Empty as exc:
                raise AssertionError("Timed out waiting for matching PUBLISH") from exc
            if predicate is None or predicate(msg):
                return msg

    def expect_no_message(self, predicate, wait=0.4):
        deadline = time.monotonic() + wait
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return
            try:
                msg = self._messages.get(timeout=rem)
            except queue.Empty:
                return
            if predicate(msg):
                raise AssertionError("Unexpected message received: %r" % (msg,))

    def close(self, send_disconnect=True):
        try:
            if send_disconnect:
                self._client.disconnect()
        except Exception:
            pass
        try:
            self._client.terminate()
        except Exception:
            pass


def make_client(client_id, clean_session=True, username=None, password=None):
    if BACKEND_NAME == "paho-mqtt":
        return _PahoMqttAdapter(
            client_id, clean_session=clean_session, username=username, password=password
        )
    return _TestingV311Adapter(
        client_id, clean_session=clean_session, username=username, password=password
    )


def unique(prefix):
    return "%s-%s" % (prefix, uuid.uuid4().hex[:10])


class MqttBindingTests(unittest.TestCase):
    def test_connect_without_credentials_empty_and_named_client_id(self):
        for cid in ("", unique("anon")):
            client = make_client(cid, clean_session=True)
            try:
                rc, sp = client.connect(HOST, PORT, keepalive=30)
                self.assertEqual(rc, 0)
                self.assertFalse(sp)
            finally:
                client.close()

    def test_connect_with_credentials_scopes_kept_session(self):
        cid = unique("cred-cid")
        key = unique("cred-key")
        c_a = make_client(cid, clean_session=False, username="alice", password="pw-one")
        try:
            rc, sp = c_a.connect(HOST, PORT, keepalive=30)
            self.assertEqual((rc, sp), (0, False))
            self.assertEqual(c_a.subscribe("t/" + key, qos=1), 1)
        finally:
            c_a.close()

        pub = make_client(unique("pub"), clean_session=True)
        try:
            self.assertEqual(pub.connect(HOST, PORT, keepalive=30), (0, False))
            pub.publish("c/deposit/" + key, b"5", qos=1)
        finally:
            pub.close()

        # Same client_id with a different password must get a fresh isolated session.
        c_b = make_client(cid, clean_session=False, username="alice", password="pw-two")
        try:
            rc, sp = c_b.connect(HOST, PORT, keepalive=30)
            self.assertEqual((rc, sp), (0, False))
            c_b.expect_no_message(lambda m: m[0] == "t/" + key, wait=0.4)
        finally:
            c_b.close()

        # Original credentials still resume their kept session and receive the offline push.
        c_a2 = make_client(cid, clean_session=False, username="alice", password="pw-one")
        try:
            rc, sp = c_a2.connect(HOST, PORT, keepalive=30)
            self.assertEqual((rc, sp), (0, True))
            topic, payload, qos, _ = c_a2.wait_message(lambda m: m[0] == "t/" + key)
            self.assertEqual(topic, "t/" + key)
            self.assertEqual(qos, 1)
            self.assertIn(b"deposited 5", payload)
        finally:
            c_a2.close()

    def test_qos0_publish_command_reaches_subscriber(self):
        key = unique("qos0")
        sub = make_client(unique("sub0"), clean_session=True)
        pub = make_client(unique("pub0"), clean_session=True)
        try:
            self.assertEqual(sub.connect(HOST, PORT), (0, False))
            self.assertEqual(sub.subscribe("t/" + key, qos=0), 0)
            self.assertEqual(pub.connect(HOST, PORT), (0, False))
            pub.publish("c/deposit/" + key, b"4", qos=0)
            _, payload, qos, _ = sub.wait_message(lambda m: b"deposited 4" in m[1])
            self.assertEqual(qos, 0)
            self.assertIn(b"deposited 4", payload)
        finally:
            pub.close()
            sub.close()

    def test_qos1_publish_and_idempotent_dedup(self):
        key = unique("idem")
        idem = unique("id")
        sub = make_client(unique("sub1"), clean_session=True)
        pub = make_client(unique("pub1"), clean_session=True)
        try:
            self.assertEqual(sub.connect(HOST, PORT), (0, False))
            self.assertEqual(sub.subscribe("t/" + key, qos=1), 1)
            self.assertEqual(pub.connect(HOST, PORT), (0, False))
            pub.publish("c/deposit/%s/%s" % (key, idem), b"7", qos=1)
            pub.publish("c/deposit/%s/%s" % (key, idem), b"7", qos=1)
            _, payload, qos, _ = sub.wait_message(lambda m: b"deposited 7" in m[1])
            self.assertEqual(qos, 1)
            self.assertIn(b"deposited 7", payload)
            sub.expect_no_message(lambda m: m[0] == "t/" + key, wait=0.4)
        finally:
            pub.close()
            sub.close()

    def test_subscribe_receives_command_and_signal_and_rejects_signal_topic(self):
        key = unique("sig")
        marker = unique("ping").encode("utf-8")
        sub = make_client(unique("subs"), clean_session=True)
        pub = make_client(unique("pubs"), clean_session=True)
        try:
            self.assertEqual(sub.connect(HOST, PORT), (0, False))
            self.assertEqual(sub.subscribe("t/" + key, qos=1), 1)
            # Subscribing directly to s/ping/<key> returns 0x80 without closing.
            self.assertEqual(sub.subscribe("s/ping/" + key, qos=1), 0x80)
            self.assertEqual(pub.connect(HOST, PORT), (0, False))
            pub.publish("c/deposit/" + key, b"2", qos=1)
            sub.wait_message(lambda m: b"deposited 2" in m[1])
            pub.publish("s/ping/" + key, marker, qos=1)
            _, payload, _, _ = sub.wait_message(lambda m: marker in m[1])
            self.assertIn(marker, payload)
        finally:
            pub.close()
            sub.close()

    def test_keepalive_ping_survival_and_silence_expiry(self):
        # Survival with explicit PINGREQ/PINGRESP inside keepalive=1.
        sock, rc, sp = _raw_connect(HOST, PORT, unique("ka-ok"), clean_session=True, keepalive=1, timeout=3.0)
        try:
            self.assertEqual((rc, sp), (0, False))
            for _ in range(3):
                time.sleep(0.6)
                sock.sendall(b"\xc0\x00")
                pkt = _read_packet(sock)
                self.assertEqual(pkt, (0xD0, b""))
        finally:
            sock.close()

        # Expiry after > 1.5s of silence with keepalive=1.
        sock2, rc2, _ = _raw_connect(HOST, PORT, unique("ka-exp"), clean_session=True, keepalive=1, timeout=3.0)
        try:
            self.assertEqual(rc2, 0)
            time.sleep(2.1)
            pkt = _read_packet(sock2)
            self.assertIsNone(pkt, "expected server to close idle keepalive=1 connection")
        finally:
            sock2.close()

    def test_unsubscribe_stops_pushes_and_persists_across_reconnect(self):
        cid = unique("unsub-cid")
        key = unique("unsub-key")
        c = make_client(cid, clean_session=False)
        pub = make_client(unique("unsub-pub"), clean_session=True)
        try:
            self.assertEqual(c.connect(HOST, PORT), (0, False))
            self.assertEqual(c.subscribe("t/" + key, qos=1), 1)
            self.assertEqual(pub.connect(HOST, PORT), (0, False))
            pub.publish("c/deposit/" + key, b"1", qos=1)
            c.wait_message(lambda m: b"deposited 1" in m[1])
            self.assertTrue(c.unsubscribe("t/" + key))
            pub.publish("c/deposit/" + key, b"2", qos=1)
            c.expect_no_message(lambda m: m[0] == "t/" + key, wait=0.4)
        finally:
            c.close()

        c2 = make_client(cid, clean_session=False)
        try:
            self.assertEqual(c2.connect(HOST, PORT), (0, True))
            pub.publish("c/deposit/" + key, b"3", qos=1)
            c2.expect_no_message(lambda m: m[0] == "t/" + key, wait=0.4)
        finally:
            c2.close()
            pub.close()

    def test_kept_session_replays_offline_commits_and_redelivers_unacked_qos1(self):
        # 1. Offline durable commits replay in order without re-subscribing.
        cid = unique("kept-cid")
        key = unique("kept-key")
        c = make_client(cid, clean_session=False)
        try:
            self.assertEqual(c.connect(HOST, PORT), (0, False))
            self.assertEqual(c.subscribe("t/" + key, qos=1), 1)
        finally:
            c.close()

        pub = make_client(unique("kept-pub"), clean_session=True)
        try:
            self.assertEqual(pub.connect(HOST, PORT), (0, False))
            pub.publish("c/deposit/" + key, b"3", qos=1)
            pub.publish("c/deposit/" + key, b"4", qos=1)
        finally:
            pub.close()

        c2 = make_client(cid, clean_session=False)
        try:
            self.assertEqual(c2.connect(HOST, PORT), (0, True))
            _, p1, q1, _ = c2.wait_message(lambda m: m[0] == "t/" + key)
            _, p2, q2, _ = c2.wait_message(lambda m: m[0] == "t/" + key)
            self.assertEqual((q1, q2), (1, 1))
            self.assertIn(b"deposited 3", p1)
            self.assertIn(b"deposited 4", p2)
        finally:
            c2.close()

        # 2. Unacknowledged QoS 1 push is redelivered on reconnect.
        cid2 = unique("redeliv-cid")
        key2 = unique("redeliv-key")
        sock, rc, sp = _raw_connect(HOST, PORT, cid2, clean_session=False, keepalive=30)
        try:
            self.assertEqual((rc, sp), (0, False))
            self.assertEqual(_raw_subscribe(sock, 1, "t/" + key2, qos=1), 1)
            _raw_publish(sock, "c/deposit/" + key2, b"9", qos=1, mid=2)
            topic, payload, qos, mid = _raw_recv_publish(sock)
            self.assertEqual((topic, qos), ("t/" + key2, 1))
            self.assertIsNotNone(mid)
            self.assertIn(b"deposited 9", payload)
            # Drop connection deliberately without sending PUBACK.
        finally:
            sock.close()

        c3 = make_client(cid2, clean_session=False)
        try:
            self.assertEqual(c3.connect(HOST, PORT), (0, True))
            topic2, payload2, qos2, _ = c3.wait_message(lambda m: m[0] == "t/" + key2)
            self.assertEqual((topic2, qos2), ("t/" + key2, 1))
            self.assertIn(b"deposited 9", payload2)
        finally:
            c3.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
