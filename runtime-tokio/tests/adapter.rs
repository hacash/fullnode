use futures::io::{AsyncReadExt, AsyncWriteExt};
use runtime::JoinError;
use std::time::Duration;
use tokio::runtime::Builder;

fn driver() -> tokio::runtime::Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn owned_runtime_drives_io_and_timers_across_host_calls() {
    let runtime = runtime_tokio::owned(driver());
    let listener = runtime
        .block_on(runtime.bind("127.0.0.1:0".parse().unwrap()))
        .unwrap();
    let mut client = runtime
        .block_on(runtime.connect(listener.local_addr().unwrap()))
        .unwrap();
    let (mut server, address) = runtime.block_on(listener.accept()).unwrap();
    assert_eq!(client.local_addr().unwrap(), address);
    assert_eq!(server.peer_addr().unwrap(), address);
    let task = runtime.spawn(async move {
        server.write_all(b"hello").await.unwrap();
    });
    let mut data = [0; 5];
    let limit = Duration::from_secs(3);
    runtime
        .block_on(runtime.timeout(limit, client.read_exact(&mut data)))
        .unwrap()
        .unwrap();
    assert_eq!(&data, b"hello");
    runtime.block_on(task).unwrap();
    let next = runtime.clone();
    drop(runtime);
    let task = next.spawn_blocking(|| 42);
    assert_eq!(next.block_on(task), Ok(42));
    let cancelled = next.spawn(std::future::pending::<()>());
    cancelled.abort();
    assert_eq!(next.block_on(cancelled), Err(JoinError::Cancelled));
}

#[test]
fn injected_handle_works_without_an_ambient_driver() {
    let owner = driver();
    let runtime = runtime_tokio::runtime(owner.handle().clone());
    let listener = runtime.bind("127.0.0.1:0".parse().unwrap());
    let timer = runtime.sleep(Duration::from_millis(1));
    let task = runtime.spawn(async move {
        timer.await;
        listener.await.unwrap().local_addr().unwrap()
    });
    assert_ne!(owner.block_on(task).unwrap().port(), 0);
}
