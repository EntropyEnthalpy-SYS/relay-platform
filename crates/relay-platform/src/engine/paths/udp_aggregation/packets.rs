//! Framing, deduplication and bounded delivery for one UDP association.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub(super) const HEADER: usize = 30;
const MAX_PACKET: usize = 65_507;
const MAX_FRAGMENTS: usize = 64;
const MAX_MEMORY: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Data = 0,
    Probe = 1,
    Echo = 2,
}

pub(super) struct Frame<'a> {
    pub kind: Kind,
    pub session: u128,
    pub seq: u64,
    pub len: usize,
    pub offset: usize,
    pub payload: &'a [u8],
}

impl Frame<'_> {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER + self.payload.len());
        buf.extend_from_slice(&[1, self.kind as u8]);
        buf.extend_from_slice(&self.session.to_be_bytes());
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&(self.len as u16).to_be_bytes());
        buf.extend_from_slice(&(self.offset as u16).to_be_bytes());
        buf.extend_from_slice(self.payload);
        buf
    }
}

pub(super) fn decode(buf: &[u8]) -> Option<Frame<'_>> {
    let payload = buf.get(HEADER..)?;
    let session = u128::from_be_bytes(buf[2..18].try_into().ok()?);
    let seq = u64::from_be_bytes(buf[18..26].try_into().ok()?);
    let len = u16::from_be_bytes(buf[26..28].try_into().ok()?) as usize;
    let offset = u16::from_be_bytes(buf[28..30].try_into().ok()?) as usize;
    if buf[0] != 1 || len > MAX_PACKET {
        return None;
    }
    // Control frames have no payload. Their length field carries the
    // smallest DATAGRAM capacity observed along the path so far.
    // Control frames have no fragments; bit zero vetoes idle maintenance.
    let control = session == 0 && offset <= 1 && payload.is_empty() && len > HEADER;
    let kind = match buf[1] {
        1 if control => Kind::Probe,
        2 if control => Kind::Echo,
        0 if session != 0
            && seq != u64::MAX
            && offset + payload.len() <= len
            && (!payload.is_empty() || len == 0) =>
        {
            Kind::Data
        }
        _ => return None,
    };
    Some(Frame {
        kind,
        session,
        seq,
        len,
        offset,
        payload,
    })
}

pub(super) fn split(
    session: u128,
    seq: u64,
    packet: &[u8],
    mtu: usize,
) -> Option<impl Iterator<Item = Vec<u8>> + '_> {
    let chunk = mtu.checked_sub(HEADER)?;
    if session == 0 || seq == u64::MAX || chunk == 0 || packet.len() > MAX_PACKET {
        return None;
    }
    let count = packet.len().div_ceil(chunk).max(1);
    if count > MAX_FRAGMENTS {
        return None;
    }
    Some((0..count).map(move |i| {
        let offset = i * chunk;
        Frame {
            kind: Kind::Data,
            session,
            seq,
            len: packet.len(),
            offset,
            payload: &packet[offset..(offset + chunk).min(packet.len())],
        }
        .encode()
    }))
}

#[derive(Clone, Default)]
pub(in crate::engine) struct Budget(Arc<AtomicUsize>);

impl Budget {
    pub(super) fn hold(&self, bytes: usize) -> Option<Hold> {
        let mut used = self.0.load(Ordering::Relaxed);
        loop {
            if bytes > MAX_MEMORY - used {
                return None;
            }
            match self.0.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => used = actual,
            }
        }
        Some(Hold {
            budget: self.clone(),
            bytes,
        })
    }
}

pub(super) struct Hold {
    budget: Budget,
    bytes: usize,
}
impl Drop for Hold {
    fn drop(&mut self) {
        self.budget.0.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

struct Packet {
    expires: Instant,
    data: Vec<u8>,
    ranges: Vec<(u16, u16)>,
    filled: usize,
    corrupt: bool,
    hold: Hold,
}

impl Packet {
    fn add(&mut self, f: Frame<'_>) {
        if self.corrupt || f.len != self.data.len() {
            self.corrupt = true;
            return;
        }
        let end = f.offset + f.payload.len();
        for &(lo, hi) in &self.ranges {
            if (lo as usize, hi as usize) == (f.offset, end)
                && &self.data[f.offset..end] == f.payload
            {
                return;
            }
            if (lo as usize) < end && hi as usize > f.offset {
                self.corrupt = true;
                return;
            }
        }
        if self.ranges.len() == MAX_FRAGMENTS {
            self.corrupt = true;
            return;
        }
        self.ranges.push((f.offset as u16, end as u16));
        self.data[f.offset..end].copy_from_slice(f.payload);
        self.filled += f.payload.len();
    }
    fn complete(&self) -> bool {
        !self.corrupt && self.filled == self.data.len()
    }
}

pub(super) struct Window {
    next: u64,
    packets: BTreeMap<u64, Packet>,
    // An earlier arrival can be behind several gaps in sequence space.
    deadlines: std::collections::BTreeSet<(Instant, u64)>,
    wait: Duration,
    used: usize,
    budget: Budget,
}

impl Window {
    pub(super) fn new(wait_ms: u8, budget: Budget) -> Option<Self> {
        if !(1..=50).contains(&wait_ms) {
            return None;
        }
        Some(Self {
            next: 0,
            packets: BTreeMap::new(),
            deadlines: Default::default(),
            wait: Duration::from_millis(wait_ms.into()),
            used: 0,
            budget,
        })
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadlines.first().map(|v| v.0)
    }

    pub(super) fn push(&mut self, now: Instant, f: Frame<'_>) -> bool {
        if f.kind != Kind::Data || f.seq < self.next {
            return false;
        }
        if let Some(packet) = self.packets.get_mut(&f.seq) {
            if now >= packet.expires {
                return false;
            }
            packet.add(f);
            return !packet.corrupt;
        }
        // Reserve payload, worst-case fragment table, packet and tree nodes
        // before allocating. Charge even an empty datagram.
        let bytes = f.len + 768;
        let Some(hold) = self.budget.hold(bytes) else {
            return false;
        };
        let expires = now + self.wait;
        let seq = f.seq;
        let mut packet = Packet {
            expires,
            data: vec![0; f.len],
            ranges: Vec::new(),
            filled: 0,
            corrupt: false,
            hold,
        };
        packet.add(f);
        self.used += bytes;
        self.deadlines.insert((expires, seq));
        self.packets.insert(seq, packet);
        true
    }

    pub(super) fn pop(&mut self, now: Instant) -> Option<(Vec<u8>, Hold)> {
        loop {
            let (&seq, packet) = self.packets.first_key_value()?;
            let ms = self.wait.as_millis() as usize;
            let full = self.packets.len() >= 128 * ms || self.used >= 256 * 1024 * ms;
            let ready = packet.complete();
            if (!ready || seq != self.next) && !full && self.deadline()? > now {
                return None;
            }
            let (_, packet) = self.packets.pop_first()?;
            self.deadlines.remove(&(packet.expires, seq));
            self.used -= packet.hold.bytes;
            self.next = seq + 1;
            if ready {
                return Some((packet.data, packet.hold));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_maximum_and_out_of_order_fragments_roundtrip_once() {
        let now = Instant::now();
        let mut w = Window::new(8, Budget::default()).unwrap();
        for (seq, len) in [0, 1, 1169, 1170, 1171, 1420, MAX_PACKET]
            .into_iter()
            .enumerate()
        {
            let input = (0..len).map(|i| (i % 241) as u8).collect::<Vec<_>>();
            let parts: Vec<_> = split(92, seq as u64, &input, 1200).unwrap().collect();
            assert_eq!(parts.len(), len.div_ceil(1170).max(1));
            for part in parts.iter().rev() {
                assert!(part.len() <= 1200);
                let frame = decode(part).unwrap();
                assert_eq!(frame.session, 92);
                assert!(w.push(now, frame));
                assert!(w.push(now, decode(part).unwrap()));
            }
            assert_eq!(w.pop(now).unwrap().0, input);
            assert!(!w.push(now, decode(&parts[0]).unwrap()));
            assert!(w.pop(now).is_none());
        }
        assert!(split(1, 0, &[0; 65508], 1200).is_none());
        assert!(split(1, 0, &[0; 65], 31).is_none());
    }

    #[test]
    fn missing_and_conflicting_fragments_do_not_reset_the_deadline() {
        let now = Instant::now();
        let mut w = Window::new(8, Budget::default()).unwrap();
        let late = now + Duration::from_millis(7);
        let end = now + Duration::from_millis(8);
        let good = split(1, 4, b"last", 1200).unwrap().next().unwrap();
        w.push(now, decode(&good).unwrap());
        let parts: Vec<_> = split(1, 1, b"missing", 34).unwrap().collect();
        w.push(late, decode(&parts[0]).unwrap());
        let mut conflict = split(1, 2, b"abcd", 1200).unwrap().next().unwrap();
        w.push(late, decode(&conflict).unwrap());
        conflict[30] ^= 1;
        assert!(!w.push(late, decode(&conflict).unwrap()));
        assert!(w.pop(late).is_none());
        assert_eq!(w.pop(end).unwrap().0, b"last");
        assert!(!w.push(end, decode(&parts[1]).unwrap()));
        assert!(w.deadline().is_none());
        conflict[29] = 1;
        assert!(decode(&conflict).is_none());
        assert!(decode(&conflict[..29]).is_none());
    }

    #[test]
    fn reservations_follow_delivery_and_release_on_cancel() {
        let now = Instant::now();
        let budget = Budget::default();
        assert!(Window::new(51, budget.clone()).is_none());
        let mut a = Window::new(50, budget.clone()).unwrap();
        let mut b = Window::new(1, budget.clone()).unwrap();
        let held = budget.hold(MAX_MEMORY - 1024).unwrap();
        let packet = split(1, 0, b"x", 1200).unwrap().next().unwrap();
        assert!(a.push(now, decode(&packet).unwrap()));
        let sent = a.pop(now).unwrap();
        assert!(!b.push(now, decode(&packet).unwrap()));
        drop(sent);
        assert!(b.push(now, decode(&packet).unwrap()));
        drop(b);
        drop(held);
        assert_eq!(budget.0.load(Ordering::Relaxed), 0);
    }
}
