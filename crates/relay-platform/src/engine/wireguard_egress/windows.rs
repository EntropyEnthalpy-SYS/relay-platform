use smoltcp::socket::tcp::{Socket, SocketBuffer};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const INITIAL: usize = 16 << 10;
pub(super) const MAX: usize = 2 << 20;

struct Window {
    allocation: OwnedSemaphorePermit,
    transferred: usize,
}

impl Window {
    fn new(pool: &Arc<Semaphore>) -> Option<Self> {
        Some(Self {
            allocation: pool.clone().try_acquire_many_owned(INITIAL as u32).ok()?,
            transferred: 0,
        })
    }

    fn resize(&mut self, size: usize, replace: impl FnOnce(Vec<u8>) -> bool) {
        self.transferred = 0;
        if size == self.allocation.num_permits() {
            return;
        }
        // Reserve the full replacement. The old ring stays live during the copy.
        let pool = self.allocation.semaphore().clone();
        if let Ok(next) = pool.try_acquire_many_owned(size as u32)
            && replace(vec![0; size])
        {
            self.allocation = next;
        }
    }

    fn advance(&mut self, n: usize, replace: impl FnOnce(Vec<u8>) -> bool) {
        let capacity = self.allocation.num_permits();
        if capacity < MAX {
            self.transferred += n;
            if self.transferred >= capacity {
                self.resize(capacity * 2, replace);
            }
        }
    }
}

pub(super) struct Windows {
    rx: Window,
    tx: Window,
}

impl Windows {
    pub(super) fn open(pool: &Arc<Semaphore>) -> Option<(Socket<'static>, Self)> {
        let windows = Self {
            rx: Window::new(pool)?,
            tx: Window::new(pool)?,
        };
        let ring = || SocketBuffer::new(vec![0; INITIAL]);
        Some((Socket::new(ring(), ring()), windows))
    }

    pub(super) fn received(&mut self, socket: &mut Socket<'_>, n: usize) {
        self.rx.advance(n, |buf| socket.resize_recv_buffer(buf));
    }

    pub(super) fn sent(&mut self, socket: &mut Socket<'_>, n: usize) {
        self.tx.advance(n, |buf| socket.resize_send_buffer(buf));
    }

    pub(super) fn idle(&mut self, socket: &mut Socket<'_>) {
        self.rx
            .resize(INITIAL, |buf| socket.resize_recv_buffer(buf));
        self.tx
            .resize(INITIAL, |buf| socket.resize_send_buffer(buf));
    }
}

#[cfg(test)]
#[test]
fn replacement_peak_and_partial_admission_are_bounded() {
    let pool = Arc::new(Semaphore::new(4 * INITIAL));
    let (mut socket, mut windows) = Windows::open(&pool).unwrap();
    let last = pool.try_acquire().unwrap();
    windows.received(&mut socket, INITIAL);
    assert_eq!(socket.recv_capacity(), INITIAL);
    drop(last);
    windows.received(&mut socket, INITIAL);
    assert_eq!(socket.recv_capacity(), 2 * INITIAL);
    assert!(Windows::open(&pool).is_none());
    assert_eq!(pool.available_permits(), INITIAL);
    windows.idle(&mut socket);
    assert_eq!(socket.recv_capacity(), INITIAL);
    let other = Windows::open(&pool).unwrap();
    assert_eq!(pool.available_permits(), 0);
    drop((socket, windows, other));
    assert_eq!(pool.available_permits(), 4 * INITIAL);
}

#[test]
fn busy_directions_grow_independently_and_stop_at_the_ceiling() {
    let pool = Arc::new(Semaphore::new(4 * MAX));
    let (mut socket, mut windows) = Windows::open(&pool).unwrap();
    for _ in 0..1024 {
        windows.sent(&mut socket, INITIAL);
    }
    assert_eq!(socket.recv_capacity(), INITIAL);
    assert_eq!(socket.send_capacity(), MAX);
    assert_eq!(pool.available_permits(), 3 * MAX - INITIAL);
    windows.idle(&mut socket);
    assert_eq!(socket.send_capacity(), INITIAL);
}
