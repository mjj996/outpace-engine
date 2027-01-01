//! Private VOD scheduling. Piece credits belong to the coordinator from assignment through
//! ordered emission; workers own sockets and never hold a caller sender.
use super::{verify_piece, PieceBuffer, VodError, VodInfo, VodTimeouts};
use acestream_peer::session::PeerSession;
use acestream_wire::{handshake::random_peer_id, message::PeerMessage};
use bytes::Bytes;
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddrV4,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, Notify},
    task::JoinSet,
    time::Instant,
};

/// In-flight piece window byte budget (16 MiB) for windows above [`MIN_WINDOW`]. Pieces of up to
/// 2 MiB can use all of [`MAX_WINDOW`].
const MAX_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
/// Every piece size keeps four pieces in flight, so four peers can each fetch one.
const MIN_WINDOW: u64 = 4;
const MAX_WINDOW: u64 = 8;
const REQUESTS: usize = 32;
const ATTEMPTS: u8 = 3;
const PIECE_DEADLINE: Duration = Duration::from_secs(120);
/// Wait at most this long without block progress on the head-of-line cursor piece before
/// hedging it onto an idle peer.
const CURSOR_HEDGE_MAX_DELAY: Duration = Duration::from_secs(4);
/// Maximum time spent sending best-effort `Cancel` frames when a hedged worker loses a race.
const CANCEL_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

fn piece_window(piece_length: u64, limit: usize) -> u64 {
    let max_for_limit = (limit as u64)
        .saturating_mul(2)
        .clamp(MIN_WINDOW, MAX_WINDOW);
    if piece_length == 0 {
        return MIN_WINDOW;
    }
    (MAX_WINDOW_BYTES / piece_length).clamp(MIN_WINDOW, max_for_limit)
}

fn cursor_hedge_delay(timeouts: VodTimeouts) -> Duration {
    CURSOR_HEDGE_MAX_DELAY.min(timeouts.block_progress / 2)
}

#[derive(Default)]
struct Availability {
    unchoked: bool,
    bits: Option<Vec<u8>>,
    /// Most recent timestamp of a job start or new unique block progress on this worker.
    last_progress: Option<Instant>,
}
impl Availability {
    fn has(&self, piece: u64) -> bool {
        self.bits
            .as_ref()
            .is_none_or(|bits| bits[piece as usize / 8] & (0x80 >> (piece % 8)) != 0)
    }
    fn control(&mut self, message: &PeerMessage, count: u64) -> Result<(), Failure> {
        match message {
            PeerMessage::Choke => self.unchoked = false,
            PeerMessage::Unchoke => self.unchoked = true,
            PeerMessage::Bitfield(bits) => {
                if bits.len() as u64 != count.div_ceil(8)
                    || (!count.is_multiple_of(8)
                        && bits
                            .last()
                            .is_some_and(|last| last & ((1 << (8 - count % 8)) - 1) != 0))
                {
                    return Err(Failure::Peer);
                }
                self.bits = Some(bits.clone());
            }
            PeerMessage::Have(index) => {
                if u64::from(*index) >= count {
                    return Err(Failure::Peer);
                }
                if let Some(bits) = &mut self.bits {
                    bits[*index as usize / 8] |= 0x80 >> (*index % 8);
                }
            }
            _ => {}
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Job {
    piece: u64,
    generation: u64,
}
#[derive(Clone, Copy)]
enum WorkerCommand {
    Fetch(Job),
    Cancel(u64),
}
#[derive(Clone, Copy)]
enum Failure {
    Peer,
    Hash,
}
struct Completion {
    worker: u64,
    job: Job,
    /// `Some(bytes)` when the piece verified; `None` when a `Cancel` completed and the worker is
    /// idle again.
    bytes: Option<Bytes>,
}
struct Worker {
    address: usize,
    commands: mpsc::Sender<WorkerCommand>,
    state: Arc<Mutex<Availability>>,
    job: Option<Job>,
}
struct Credit {
    attempts: Vec<u8>,
    owners: Vec<u64>,
    last_hedge_at: Option<Instant>,
    bytes: Option<Bytes>,
}
impl Credit {
    fn new(peers: usize) -> Self {
        Self {
            attempts: vec![0; peers],
            owners: Vec::new(),
            last_hedge_at: None,
            bytes: None,
        }
    }
}

pub(super) struct DownloadOptions {
    pub(super) timeouts: VodTimeouts,
    pub(super) concurrency: usize,
    pub(super) peer_policy: crate::peer_policy::PeerPolicy,
}

pub(super) async fn download_vod_pieces_with_policy(
    info: VodInfo,
    peers: Vec<SocketAddrV4>,
    tx: mpsc::Sender<Bytes>,
    first: u64,
    end: u64,
    timeouts: VodTimeouts,
    concurrency: usize,
) -> Result<(), VodError> {
    download_with_network_policy(
        info,
        peers,
        tx,
        first..end,
        DownloadOptions {
            timeouts,
            concurrency,
            peer_policy: Default::default(),
        },
    )
    .await
}

pub(super) async fn download_with_network_policy(
    info: impl Into<Arc<VodInfo>>,
    peers: Vec<SocketAddrV4>,
    tx: mpsc::Sender<Bytes>,
    range: std::ops::Range<u64>,
    options: DownloadOptions,
) -> Result<(), VodError> {
    let DownloadOptions {
        timeouts,
        concurrency,
        peer_policy,
    } = options;
    let info = info.into();
    let first = range.start;
    let end = range.end.min(info.piece_count());
    if first >= end {
        return Ok(());
    }
    let supplied = peers.len();
    let mut unique = HashSet::new();
    let peers: Vec<_> = peers
        .into_iter()
        .filter(|peer| peer_policy.permits(*peer) && unique.insert(*peer))
        .collect();
    if supplied > 0 && peers.is_empty() {
        return Err(VodError::PeerPolicyDenied);
    }
    let notify = Arc::new(Notify::new());
    let (results, mut completions) = mpsc::channel::<Completion>(4);
    let mut tasks = JoinSet::new();
    let mut workers = BTreeMap::<u64, Worker>::new();
    let mut banned = vec![false; peers.len()];
    let mut credits = BTreeMap::<u64, Credit>::new();
    let mut cursor = first;
    let mut generation = 0u64;
    let mut next_worker = 0u64;
    let mut round_robin = 0u64;
    let limit = concurrency.clamp(1, 4);
    let window = piece_window(info.piece_length, limit);
    let hedge_delay = cursor_hedge_delay(timeouts);
    let outcome = loop {
        if cursor == end {
            break Ok(());
        }
        if tx.is_closed() {
            break Err(VodError::ConsumerGone);
        }
        // Do not admit more work while caller capacity is unavailable. Bytes move, never clone.
        if credits
            .get(&cursor)
            .is_some_and(|credit| credit.bytes.is_some())
        {
            let bytes = credits.get_mut(&cursor).unwrap().bytes.take().unwrap();
            if tx.send(bytes).await.is_err() {
                break Err(VodError::ConsumerGone);
            }
            credits.remove(&cursor);
            cursor += 1;
            continue;
        }
        for piece in cursor..end.min(cursor.saturating_add(window)) {
            credits
                .entry(piece)
                .or_insert_with(|| Credit::new(peers.len()));
        }
        // Connect only addresses with remaining frontier budget. Idle/unavailable failures
        // consume that budget; later successful pieces never reset it.
        while workers.len() < limit {
            let frontier = &credits[&cursor];
            let address = (0..peers.len())
                .filter(|&address| {
                    !banned[address]
                        && frontier.attempts[address] < ATTEMPTS
                        && !workers.values().any(|worker| worker.address == address)
                })
                .min_by_key(|&address| frontier.attempts[address]);
            let Some(address) = address else {
                break;
            };
            let id = next_worker;
            next_worker += 1;
            let (commands, receiver) = mpsc::channel(4);
            let state = Arc::new(Mutex::new(Availability::default()));
            let worker_info = info.clone();
            let worker_state = state.clone();
            let worker_notify = notify.clone();
            let worker_results = results.clone();
            let addr = peers[address];
            let worker_policy = peer_policy.clone();
            tasks.spawn(async move {
                let result = run_worker(
                    WorkerContext {
                        id,
                        address: addr,
                        peer_policy: worker_policy,
                        info: worker_info,
                        results: worker_results,
                        state: worker_state,
                        notify: worker_notify,
                        timeouts,
                    },
                    receiver,
                )
                .await;
                (id, result)
            });
            workers.insert(
                id,
                Worker {
                    address,
                    commands,
                    state,
                    job: None,
                },
            );
        }
        for (&piece, credit) in &mut credits {
            if !credit.owners.is_empty() || credit.bytes.is_some() {
                continue;
            }
            let eligible = workers
                .iter()
                .filter(|(_, worker)| {
                    let state = worker.state.lock().unwrap();
                    worker.job.is_none()
                        && state.unchoked
                        && state.has(piece)
                        && !banned[worker.address]
                        && credit.attempts[worker.address] < ATTEMPTS
                })
                .min_by_key(|(&id, worker)| (credit.attempts[worker.address], id < round_robin, id))
                .map(|(&id, _)| id);
            if let Some(id) = eligible {
                generation += 1;
                let job = Job { piece, generation };
                let worker = workers.get_mut(&id).unwrap();
                if worker.commands.try_send(WorkerCommand::Fetch(job)).is_ok() {
                    credit.attempts[worker.address] += 1;
                    credit.owners.push(id);
                    worker.state.lock().unwrap().last_progress = Some(Instant::now());
                    worker.job = Some(job);
                    round_robin = id + 1;
                }
            }
        }
        // Straggler hedge for the head-of-line cursor piece: if its sole owner has made no
        // block progress for `hedge_delay`, assign a second idle peer and cancel the loser
        // once the first verified copy arrives.
        let mut hedge_wake_at: Option<Instant> = None;
        if !hedge_delay.is_zero() {
            if let Some(frontier) = credits.get_mut(&cursor) {
                if frontier.bytes.is_none() && frontier.owners.len() == 1 {
                    let primary_id = frontier.owners[0];
                    let eligible_hedge = workers
                        .iter()
                        .filter(|(&id, worker)| {
                            let state = worker.state.lock().unwrap();
                            id != primary_id
                                && worker.job.is_none()
                                && state.unchoked
                                && state.has(cursor)
                                && !banned[worker.address]
                                && frontier.attempts[worker.address] < ATTEMPTS
                        })
                        .min_by_key(|(&id, worker)| {
                            (frontier.attempts[worker.address], id < round_robin, id)
                        })
                        .map(|(&id, _)| id);
                    if let Some(hedge_id) = eligible_hedge {
                        let now = Instant::now();
                        let primary_progress = workers
                            .get(&primary_id)
                            .and_then(|w| w.state.lock().unwrap().last_progress)
                            .unwrap_or(now);
                        let stall_due = primary_progress + hedge_delay;
                        let backoff_due = frontier
                            .last_hedge_at
                            .map_or(stall_due, |last| (last + hedge_delay).max(stall_due));
                        if now >= backoff_due {
                            generation += 1;
                            let job = Job {
                                piece: cursor,
                                generation,
                            };
                            let worker = workers.get_mut(&hedge_id).unwrap();
                            if worker.commands.try_send(WorkerCommand::Fetch(job)).is_ok() {
                                frontier.attempts[worker.address] += 1;
                                frontier.owners.push(hedge_id);
                                frontier.last_hedge_at = Some(now);
                                worker.state.lock().unwrap().last_progress = Some(now);
                                worker.job = Some(job);
                                round_robin = hedge_id + 1;
                            }
                        } else {
                            hedge_wake_at = Some(backoff_due);
                        }
                    }
                }
            }
        }
        if workers.is_empty() {
            break Err(VodError::Unrecoverable(cursor));
        }
        tokio::select! {
            biased;
            _ = tx.closed() => break Err(VodError::ConsumerGone),
            Some(completion) = completions.recv() => {
                if let Some(worker) = workers.get_mut(&completion.worker) {
                    if worker.job.is_some_and(|job| job.piece == completion.job.piece && job.generation == completion.job.generation) {
                        worker.job = None;
                        let mut losers = Vec::new();
                        if let Some(bytes) = completion.bytes {
                            if let Some(credit) = credits.get_mut(&completion.job.piece) {
                                if credit.owners.contains(&completion.worker) && credit.bytes.is_none() {
                                    credit.bytes = Some(bytes);
                                    losers.extend(
                                        credit
                                            .owners
                                            .drain(..)
                                            .filter(|&owner_id| owner_id != completion.worker),
                                    );
                                }
                            }
                        }
                        for loser_id in losers {
                            if let Some(loser) = workers.get_mut(&loser_id) {
                                if let Some(loser_job) = loser.job {
                                    if loser_job.piece == completion.job.piece {
                                        // Keep `loser.job` recorded until the worker acknowledges
                                        // the cancel via `Completion { bytes: None }` so any
                                        // in-flight write error is not misattributed to `cursor`.
                                        let _ = loser
                                            .commands
                                            .try_send(WorkerCommand::Cancel(loser_job.generation));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some(joined) = tasks.join_next() => {
                match joined {
                    Ok((id, failure)) => {
                        if let Some(worker) = workers.remove(&id) {
                            if matches!(failure, Err(Failure::Hash)) { banned[worker.address] = true; }
                            if let Some(job) = worker.job {
                                if let Some(credit) = credits.get_mut(&job.piece) {
                                    credit.owners.retain(|&owner_id| owner_id != id);
                                }
                            } else {
                                credits.get_mut(&cursor).unwrap().attempts[worker.address] += 1;
                            }
                        }
                    }
                    Err(_) => break Err(VodError::Unrecoverable(cursor)),
                }
            }
            _ = async {
                match hedge_wake_at {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {}
            _ = notify.notified() => {}
        }
    };
    // JoinSet also aborts on parent-future drop. Every explicit return joins socket owners.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    outcome
}

struct WorkerContext {
    peer_policy: crate::peer_policy::PeerPolicy,
    id: u64,
    address: SocketAddrV4,
    info: Arc<VodInfo>,
    results: mpsc::Sender<Completion>,
    state: Arc<Mutex<Availability>>,
    notify: Arc<Notify>,
    timeouts: VodTimeouts,
}

async fn run_worker(
    context: WorkerContext,
    mut commands: mpsc::Receiver<WorkerCommand>,
) -> Result<(), Failure> {
    let WorkerContext {
        peer_policy,
        id,
        address,
        info,
        results,
        state,
        notify,
        timeouts,
    } = context;
    let session = tokio::time::timeout(
        timeouts.connect,
        peer_policy.dial_with(address, crate::proxy::connect_peer),
    )
    .await
    .map_err(|_| Failure::Peer)?
    .map_err(|_| Failure::Peer)?;
    let mut session = session.with_protocol(info.peer_protocol);
    tokio::time::timeout(
        timeouts.handshake,
        session.perform_handshake(info.infohash, random_peer_id()),
    )
    .await
    .map_err(|_| Failure::Peer)?
    .map_err(|_| Failure::Peer)?;
    write(&mut session, &PeerMessage::Interested, timeouts.write).await?;
    let mut idle_deadline = Instant::now() + timeouts.unchoke;
    loop {
        tokio::select! {
            biased;
            cmd = commands.recv() => {
                let Some(cmd) = cmd else { return Ok(()); };
                let job = match cmd {
                    WorkerCommand::Fetch(job) => job,
                    // A cancel for an already-completed job is a harmless race; stay idle.
                    WorkerCommand::Cancel(_) => continue,
                };
                let bytes = fetch_piece_cancellable(
                    &mut session,
                    &info,
                    job,
                    &state,
                    timeouts,
                    Some(&mut commands),
                )
                .await?;
                results
                    .send(Completion {
                        worker: id,
                        job,
                        bytes,
                    })
                    .await
                    .map_err(|_| Failure::Peer)?;
                idle_deadline = Instant::now() + timeouts.unchoke;
            }
            message = tokio::time::timeout_at(idle_deadline, session.read_message()) => {
                let message = message.map_err(|_| Failure::Peer)?.map_err(|_| Failure::Peer)?;
                state.lock().unwrap().control(&message, info.piece_count())?;
                notify.notify_one();
            }
        }
    }
}

async fn write<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut PeerSession<S>,
    message: &PeerMessage,
    timeout: Duration,
) -> Result<(), Failure> {
    tokio::time::timeout(timeout, session.send(message))
        .await
        .map_err(|_| Failure::Peer)?
        .map_err(|_| Failure::Peer)
}

async fn write_frame<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut PeerSession<S>,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), Failure> {
    tokio::time::timeout(timeout, session.send_frame(frame))
        .await
        .map_err(|_| Failure::Peer)?
        .map_err(|_| Failure::Peer)
}

fn push_bt_request_or_cancel(buf: &mut Vec<u8>, msg_id: u8, index: u32, begin: u32, length: u32) {
    buf.extend_from_slice(&13u32.to_be_bytes());
    buf.push(msg_id);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(&begin.to_be_bytes());
    buf.extend_from_slice(&length.to_be_bytes());
}

#[cfg(test)]
async fn fetch_piece<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut PeerSession<S>,
    info: &VodInfo,
    piece: u64,
    state: &Mutex<Availability>,
    timeouts: VodTimeouts,
) -> Result<Bytes, Failure> {
    fetch_piece_cancellable(
        session,
        info,
        Job {
            piece,
            generation: 0,
        },
        state,
        timeouts,
        None,
    )
    .await?
    .ok_or(Failure::Peer)
}

async fn fetch_piece_cancellable<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut PeerSession<S>,
    info: &VodInfo,
    job: Job,
    state: &Mutex<Availability>,
    timeouts: VodTimeouts,
    commands: Option<&mut mpsc::Receiver<WorkerCommand>>,
) -> Result<Option<Bytes>, Failure> {
    tokio::time::timeout(
        PIECE_DEADLINE,
        assemble_piece(session, info, job, state, timeouts, commands),
    )
    .await
    .map_err(|_| Failure::Peer)?
}

async fn assemble_piece<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut PeerSession<S>,
    info: &VodInfo,
    job: Job,
    state: &Mutex<Availability>,
    timeouts: VodTimeouts,
    mut commands: Option<&mut mpsc::Receiver<WorkerCommand>>,
) -> Result<Option<Bytes>, Failure> {
    const BT_MSG_REQUEST: u8 = 6;
    const BT_MSG_CANCEL: u8 = 8;

    let piece = job.piece;
    let len = info.piece_size(piece) as usize;
    let mut buffer = PieceBuffer::new(len);
    // `sent` is the high water of bytes ever requested. `next` is the cursor
    // the pipeline fills from. A choke rewinds `next` over blocks the peer
    // dropped; `sent` stays put so a late block from before the choke is kept.
    let mut sent = 0usize;
    let mut next = 0usize;
    let mut outstanding = Vec::<(usize, usize)>::with_capacity(REQUESTS);
    let mut request_batch = Vec::<u8>::with_capacity(REQUESTS * 17);
    let mut deadline = Instant::now() + timeouts.block_progress;
    loop {
        let unchoked = state.lock().unwrap().unchoked;
        if unchoked {
            request_batch.clear();
            while outstanding.len() < REQUESTS && next < len {
                let length = (info.chunk_length as usize).min(len - next);
                // Only the post-choke refill walks backward. The steady-state
                // cursor never sits behind `sent`, so this is a single compare.
                if next < sent && length > 0 && buffer.covers(next, next + length) {
                    next += length;
                    continue;
                }
                push_bt_request_or_cancel(
                    &mut request_batch,
                    BT_MSG_REQUEST,
                    piece as u32,
                    next as u32,
                    length as u32,
                );
                outstanding.push((next, next + length));
                next += length;
                sent = sent.max(next);
            }
            if !request_batch.is_empty() {
                write_frame(
                    session,
                    &request_batch,
                    timeouts
                        .write
                        .min(deadline.saturating_duration_since(Instant::now())),
                )
                .await?;
            }
        }
        let message = tokio::select! {
            biased;
            cmd = async {
                match commands.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match cmd {
                    Some(WorkerCommand::Cancel(cancel_gen)) if cancel_gen == job.generation => {
                        if !outstanding.is_empty() {
                            request_batch.clear();
                            for &(start, end) in &outstanding {
                                push_bt_request_or_cancel(
                                    &mut request_batch,
                                    BT_MSG_CANCEL,
                                    piece as u32,
                                    start as u32,
                                    (end - start) as u32,
                                );
                            }
                            write_frame(
                                session,
                                &request_batch,
                                timeouts.write.min(CANCEL_WRITE_TIMEOUT),
                            )
                            .await?;
                        }
                        return Ok(None);
                    }
                    Some(WorkerCommand::Cancel(_)) => continue,
                    // A new Fetch is only dispatched after Cancel; disconnect if ordering ever
                    // drifts so the coordinator never strands the new job on this worker.
                    Some(WorkerCommand::Fetch(_)) => return Err(Failure::Peer),
                    None => return Ok(None),
                }
            }
            message = tokio::time::timeout_at(deadline, session.read_message()) => {
                message
                    .map_err(|_| Failure::Peer)?
                    .map_err(|_| Failure::Peer)?
            }
        };
        match &message {
            PeerMessage::Piece {
                index,
                begin,
                block,
            } if u64::from(*index) == piece => {
                let begin_usize = *begin as usize;
                let end = begin_usize.checked_add(block.len()).ok_or(Failure::Peer)?;
                if end > sent {
                    return Err(Failure::Peer);
                }
                let progress = buffer.add_block(*begin, block).map_err(|_| Failure::Peer)?;
                if let Some(pos) = outstanding
                    .iter()
                    .position(|&(start, oend)| start == begin_usize && oend == end)
                {
                    outstanding.remove(pos);
                } else {
                    outstanding.retain(|&(start, oend)| !buffer.covers(start, oend));
                }
                if buffer.is_complete() {
                    if !verify_piece(&info.piece_hashes[piece as usize], &buffer.bytes) {
                        return Err(Failure::Hash);
                    }
                    return Ok(Some(Bytes::from(buffer.bytes)));
                }
                if progress {
                    let now = Instant::now();
                    deadline = now + timeouts.block_progress;
                    state.lock().unwrap().last_progress = Some(now);
                }
            }
            // Standard peers discard queued requests on choke. Drop the
            // unreceived range and rewind so the following unchoke sends it again.
            PeerMessage::Choke => {
                state
                    .lock()
                    .unwrap()
                    .control(&message, info.piece_count())?;
                outstanding.retain(|&(start, end)| !buffer.covers(start, end));
                if let Some(&(start, _)) = outstanding.first() {
                    next = start;
                }
                outstanding.clear();
            }
            _ => state
                .lock()
                .unwrap()
                .control(&message, info.piece_count())?,
        }
    }
}

#[cfg(test)]
mod coordinator_tests;
