use super::*;
use boringtun::noise::STANDARD_TYPES;
use rand::{Rng, RngCore};

const BASIC: [u32; 4] = [101, 102, 103, 104];
const INIT: usize = 8;
const RESPONSE: usize = 12;

pub(super) struct Transport {
    pub udp: UdpSocket,
    pub types: [u32; 4],
}

impl Transport {
    pub async fn bind(endpoint: SocketAddr, awg: bool) -> Result<Self> {
        let udp = UdpSocket::bind(endpoint).await?;
        let fd = socket2::SockRef::from(&udp);
        fd.set_recv_buffer_size(4 << 20)?;
        tracing::info!(
            awg,
            receive_bytes = fd.recv_buffer_size()?,
            "WireGuard exit UDP receive buffer"
        );
        Ok(Self {
            udp,
            types: if awg { BASIC } else { STANDARD_TYPES },
        })
    }

    pub fn frame<'a>(&self, wire: &'a [u8]) -> &'a [u8] {
        if self.types == BASIC {
            // A data counter can equal H1 at offset 8. Never strip data as padding.
            if wire.starts_with(&BASIC[3].to_le_bytes()) {
                return wire;
            }
            for (len, skip, kind) in [(148, INIT, BASIC[0]), (92, RESPONSE, BASIC[1])] {
                if wire.len() == len + skip && wire[skip..].starts_with(&kind.to_le_bytes()) {
                    return &wire[skip..];
                }
            }
            // Do not accept an unpadded handshake, even with a valid MAC.
            if !wire.starts_with(&BASIC[2].to_le_bytes()) {
                return &[];
            }
        }
        wire
    }

    pub async fn send_to(&self, frame: &[u8], addr: SocketAddr) -> Result<()> {
        if self.types == BASIC
            && (frame.starts_with(&BASIC[0].to_le_bytes())
                || frame.starts_with(&BASIC[1].to_le_bytes()))
        {
            let mut buf = [0; 148 + INIT];
            let skip = if frame.len() == 148 {
                // One short junk datagram before every initiation, including retries.
                let size = rand::thread_rng().gen_range(10..=20);
                rand::thread_rng().fill_bytes(&mut buf[..size]);
                self.udp.send_to(&buf[..size], addr).await?;
                INIT
            } else {
                RESPONSE
            };
            rand::thread_rng().fill_bytes(&mut buf[..skip]);
            let end = skip + frame.len();
            buf[skip..end].copy_from_slice(frame);
            self.udp.send_to(&buf[..end], addr).await?;
        } else {
            self.udp.send_to(frame, addr).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(result: TunnResult<'_>) -> Vec<u8> {
        let TunnResult::WriteToNetwork(bytes) = result else {
            panic!("expected wire packet")
        };
        bytes.to_vec()
    }

    #[tokio::test]
    async fn challenge_retry_mac_and_replay_use_the_same_wire_types() {
        let ip = Some(IpAddr::from([10, 50, 0, 2]));
        let a = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let b = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&b), 0));
        let mut client = Tunn::new(a.clone(), PublicKey::from(&b), None, None, 0, None)
            .with_message_types(BASIC);
        let mut server = Tunn::new(b, PublicKey::from(&a), None, None, 1, Some(limiter))
            .with_message_types(BASIC);
        let mut buf = [0; 2048];
        let init = network(client.format_handshake_initiation(&mut buf, false));
        assert!(Tunn::parse_incoming_packet(&init).is_err());
        let mut damaged = init.clone();
        damaged[120] ^= 1;
        assert!(matches!(
            server.decapsulate(ip, &damaged, &mut buf),
            TunnResult::Err(_)
        ));
        let cookie = network(server.decapsulate(ip, &init, &mut buf));
        assert_eq!(&cookie[..4], &103u32.to_le_bytes());
        assert!(matches!(
            client.decapsulate(ip, &cookie, &mut buf),
            TunnResult::Done
        ));
        let retry = network(client.format_handshake_initiation(&mut buf, true));
        let reply = network(server.decapsulate(ip, &retry, &mut buf));
        assert_eq!(&reply[..4], &102u32.to_le_bytes());
        assert!(matches!(
            server.decapsulate(ip, &retry, &mut buf),
            TunnResult::Err(_)
        ));
        let keepalive = network(client.decapsulate(ip, &reply, &mut buf));
        assert_eq!(&keepalive[..4], &104u32.to_le_bytes());
        assert!(matches!(
            server.decapsulate(ip, &keepalive, &mut buf),
            TunnResult::Done
        ));
        assert!(matches!(
            server.decapsulate(ip, &keepalive, &mut buf),
            TunnResult::Err(_)
        ));

        let port = Transport::bind("127.0.0.1:0".parse().unwrap(), true)
            .await
            .unwrap();
        assert!(port.frame(&init).is_empty());
        let mut data = [0; 156];
        data[..4].copy_from_slice(&104u32.to_le_bytes());
        data[8..12].copy_from_slice(&101u32.to_le_bytes());
        assert_eq!(port.frame(&data), data);
    }
}
