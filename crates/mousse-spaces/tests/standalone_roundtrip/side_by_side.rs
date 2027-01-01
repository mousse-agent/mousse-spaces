//! Requests for different Groups side by side, on as many threads as
//! `mousse-spaces serve` has.
use super::*;

const WAIT: Duration = Duration::from_secs(20);

/// Groups of Mina's.
fn groups<const N: usize>(root: &Path) -> [(Id, Id); N] {
    let mut store = Service::open(root).unwrap();
    std::array::from_fn(|n| {
        let g = store
            .create(&key(3), [n as u8 + 1; 16], "Atlas", "Mina")
            .unwrap();
        (g.group, g.general)
    })
}

/// Keeps writers of `group` waiting in the store until dropped: SQLite retries
/// for two seconds, on the thread of the request.
fn stall(root: &Path, group: Id) -> rusqlite::Connection {
    let slot = root.join("spaces").join(hex::encode(group));
    let db = rusqlite::Connection::open(slot.join("space.sqlite")).unwrap();
    db.busy_timeout(WAIT).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    db
}

async fn post(e: &Endpoint, (group, general): (Id, Id), text: &str) -> Result<u64, Error> {
    let mina = key(3);
    let mut client = e.open(&mina, group).await?;
    let draft = client.prepare(general, text)?;
    Ok(client.transmit(&draft).await?.acknowledge().await?.seq)
}

fn owned_by_mina(op: Id) -> Owner {
    Owner::new(op, "Atlas".into(), "Mina".into(), &key(3))
}

/// On a host with one processor, which has the fewest threads.
fn serving(test: impl std::future::Future<Output = ()>) {
    mousse_spaces::runtime(1).unwrap().block_on(test);
}

#[test]
fn a_group_that_stalls_holds_up_only_itself() {
    let root = tempfile::tempdir().unwrap();
    let [a, b] = groups(root.path());
    serving(async {
        let server = Keys::generate().start(root.path()).await;
        let e = &server.endpoint;
        // Open both files first: that is not what this is about.
        assert_eq!(post(e, a, "first").await, Ok(1));
        assert_eq!(post(e, b, "first").await, Ok(1));

        let stalled = stall(root.path(), a.0);
        // More of them than the server has threads, one after the other: with
        // two seconds for each, they are far from done when the others are.
        let waiting: Vec<_> = (0..6)
            .map(|n| {
                let e = e.clone();
                tokio::spawn(async move { post(&e, a, &format!("{n}")).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The other Group is read and written, and a new one is made.
        for n in 2..=5 {
            assert_eq!(timeout(WAIT, post(e, b, "busy")).await.unwrap(), Ok(n));
        }
        let creator = key(2);
        let made = e.create(&creator, [7; 16], owned_by_mina([7; 16]));
        let made = timeout(WAIT, made).await.unwrap().unwrap();
        assert_ne!(made.group, a.0);
        let done = waiting.iter().filter(|w| w.is_finished()).count();
        assert!(done < waiting.len(), "the stalled Group was waited for");

        // Those that did not give up are committed, one after the other.
        drop(stalled);
        let mut seqs = Vec::new();
        for w in waiting {
            seqs.extend(timeout(WAIT, w).await.unwrap().unwrap().ok());
        }
        seqs.sort_unstable();
        let last = seqs.len() as u64 + 1;
        assert_eq!(seqs, (2..=last).collect::<Vec<_>>());
        assert_eq!(post(e, a, "after").await, Ok(last + 1));
        server.shutdown().await;
    });
}

/// Three Groups that stall leave a thread for the others, on any host.
#[test]
fn several_groups_that_stall_hold_up_only_themselves() {
    for cpus in [1, 2, 16] {
        let root = tempfile::tempdir().unwrap();
        let [quiet, stalling @ ..] = groups::<4>(root.path());
        mousse_spaces::runtime(cpus).unwrap().block_on(async {
            let server = Keys::generate().start(root.path()).await;
            let e = &server.endpoint;
            for g in [&[quiet], &stalling[..]].concat() {
                assert_eq!(post(e, g, "first").await, Ok(1));
            }
            let stalled = stalling.map(|g| stall(root.path(), g.0));
            // Two seconds for each, one after the other in each Group.
            let waiting = stalling.map(|g| {
                [(); 4].map(|()| {
                    let e = e.clone();
                    tokio::spawn(async move { post(&e, g, "stalled").await })
                })
            });
            tokio::time::sleep(Duration::from_millis(300)).await;
            for n in 2..=5 {
                assert_eq!(timeout(WAIT, post(e, quiet, "quiet")).await.unwrap(), Ok(n));
            }
            for group in &waiting {
                let done = group.iter().filter(|w| w.is_finished()).count();
                assert!(done < group.len(), "{cpus} processors: waited for a Group");
            }
            drop(stalled);
            for w in waiting.into_iter().flatten() {
                let _ = timeout(WAIT, w).await.unwrap().unwrap();
            }
            server.shutdown().await;
        });
    }
}

/// The creator asks again about a Group that is busy.
#[test]
fn a_repeated_create_waits_for_its_group_without_a_thread() {
    let root = tempfile::tempdir().unwrap();
    serving(async {
        let server = Keys::generate().start(root.path()).await;
        let e = &server.endpoint;
        let create = |op| {
            let e = e.clone();
            async move {
                let owner = owned_by_mina([op; 16]);
                e.create(&key(2), [op; 16], owner).await
            }
        };
        // The same operation at the same time makes one Group.
        let (one, two) = tokio::join!(tokio::spawn(create(1)), tokio::spawn(create(1)));
        let (one, two) = (one.unwrap().unwrap(), two.unwrap().unwrap());
        assert_eq!(
            (one.group, one.owner, one.general),
            (two.group, two.owner, two.general)
        );
        let a = (one.group, one.general);
        let two = create(2).await.unwrap();
        let b = (two.group, two.general);
        assert_eq!(post(e, a, "first").await, Ok(1));

        let stalled = stall(root.path(), a.0);
        // Two seconds for each, all of them before the creator's.
        let sending: Vec<_> = (0..3)
            .map(|_| {
                let e = e.clone();
                tokio::spawn(async move { post(&e, a, "stalled").await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let again: Vec<_> = (0..4).map(|_| tokio::spawn(create(1))).collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(timeout(WAIT, post(e, b, "quiet")).await.unwrap(), Ok(1));
        assert!(
            again.iter().any(|a| !a.is_finished()),
            "the stalled Group was waited for"
        );
        drop(stalled);
        for s in sending {
            let _ = timeout(WAIT, s).await.unwrap().unwrap();
        }
        for a in again {
            let made = timeout(WAIT, a).await.unwrap().unwrap().unwrap();
            assert_eq!(made.group, one.group);
        }
        server.shutdown().await;
    });
}

/// What was running when the server was told to stop is over when it stopped.
#[test]
fn stopping_waits_for_a_commit_in_every_group() {
    let root = tempfile::tempdir().unwrap();
    let [a, b] = groups(root.path());
    serving(async {
        let server = Keys::generate().start(root.path()).await;
        for g in [a, b] {
            assert_eq!(post(&server.endpoint, g, "first").await, Ok(1));
        }
        let stalled = [a, b].map(|g| stall(root.path(), g.0));
        for g in [a, b] {
            let e = server.endpoint.clone();
            tokio::spawn(async move { post(&e, g, "last").await });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut stopping = tokio::spawn(server.shutdown());
        let early = timeout(Duration::from_millis(200), &mut stopping).await;
        assert!(early.is_err(), "stopped with a commit still running");
        let [in_a, in_b] = stalled;
        drop(in_a);
        let early = timeout(Duration::from_millis(200), &mut stopping).await;
        assert!(early.is_err(), "stopped with a commit still running");
        drop(in_b);
        timeout(WAIT, stopping).await.unwrap().unwrap();
        // The store is let go of, and both messages are there.
        let store = Service::open(root.path()).unwrap();
        for (group, general) in [a, b] {
            let session = store.session(group, &key(3)).unwrap();
            let page = session.listing(&newest(general), ROOM, now().unwrap());
            assert_eq!(page.unwrap().head, 2);
        }
    });
}
