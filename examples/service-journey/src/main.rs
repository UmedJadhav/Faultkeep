//! Real process/actor and PostgreSQL adapters for the isolated service journey.
//! This executable is a demo adapter; it is not a packaged production daemon.
use faultkeep_actor_plugin::{ActorPlugin, ArithmeticRequest};
use faultkeep_agent::process::{ProcessScope, ProcessSpawner, SpawnSpec, StdProcessSpawner};
use faultkeep_control::store::{ControlRepository, PostgresRepository, StoreBounds};
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use std::{
    env,
    error::Error,
    future::Future,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    num::NonZeroUsize,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("worker") if args.len() == 5 => worker(&args[1..]),
        Some("supervise") if args.len() == 5 => supervise(&args[1..]),
        Some("store") if args.len() >= 2 => store(&args[1..]),
        _ => Err("usage: faultkeep-journey <worker|supervise> PORT REVISION NODE GENERATION | store OP [ARGS]".into()),
    }
}

fn worker(args: &[String]) -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind(format!("127.0.0.1:{}", args[0]))?;
    let generation: u64 = args[3].parse()?;
    let mut actor = ActorPlugin::start(generation, NonZeroUsize::new(3).unwrap())?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        let Ok(request) = request(&mut stream) else {
            continue;
        };
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or(path);
        let (status, body) = match path {
            "/health" if args[1] == "BAD" || !actor.is_healthy() => (503, json!({"ready":false})),
            "/panic" => {
                let failed = actor
                    .handle_request(ArithmeticRequest::PanicWorker)
                    .is_err();
                (
                    200,
                    json!({"isolated":failed,"pid":std::process::id(),"generation":generation}),
                )
            }
            "/ignore-term" => {
                signal_hook::flag::register(
                    signal_hook::consts::SIGTERM,
                    Arc::new(AtomicBool::new(false)),
                )?;
                (200, json!({"ignoring_term":true}))
            }
            "/abort" => std::process::abort(),
            _ => match actor.handle_request(ArithmeticRequest::Add(20, 22)) {
                Ok(value) => (
                    200,
                    json!({"value":value,"revision":args[1],"node":args[2],"generation":generation,"pid":std::process::id()}),
                ),
                Err(_) => (503, json!({"error":"actor unavailable"})),
            },
        };
        let _ = respond(&mut stream, status, &body);
    }
    Ok(())
}

fn request(stream: &mut TcpStream) -> Result<String, Box<dyn Error>> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut bytes = Vec::new();
    let mut byte = [0];
    while bytes.len() < 8192 {
        if stream.read(&mut byte)? == 0 {
            break;
        }
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !bytes.ends_with(b"\r\n\r\n") {
        return Err("incomplete or oversized request".into());
    }
    Ok(String::from_utf8(bytes)?)
}
fn respond(stream: &mut TcpStream, status: u16, body: &Value) -> Result<(), Box<dyn Error>> {
    let body = serde_json::to_vec(body)?;
    write!(
        stream,
        "HTTP/1.1 {status} result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)?;
    Ok(())
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("synchronous process spawn unexpectedly yielded"),
    }
}
fn supervise(args: &[String]) -> Result<(), Box<dyn Error>> {
    // The outer demo owns this helper's process group. The real spawner owns/reaps
    // each child; no PID reuse is used as a signalling capability by this helper.
    let mut generation: u64 = args[3].parse()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))?;
    loop {
        let mut spec = SpawnSpec::new(env::current_exe()?);
        spec.scope = ProcessScope::Leader;
        spec.arguments = [
            "worker",
            &args[0],
            &args[1],
            &args[2],
            &generation.to_string(),
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        let child = ready(StdProcessSpawner.spawn(spec))?;
        println!(
            "{}",
            json!({"event":"spawn","pid":child.pid.get(),"generation":generation})
        );
        let started = Instant::now();
        let exit = loop {
            if let Some(exit) = child.exit.try_wait() {
                break exit;
            }
            if shutdown.load(Ordering::Acquire) {
                let exit = child
                    .termination
                    .terminate(Instant::now() + Duration::from_secs(1));
                println!(
                    "{}",
                    json!({"event":"shutdown","cause":format!("{:?}",exit.cause)})
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        println!(
            "{}",
            json!({"event":"exit","cause":format!("{:?}",exit.cause),"generation":generation})
        );
        generation = generation.checked_add(1).ok_or("generation exhausted")?;
        // Bound restart rate. Production restart intensity is a separate platform gate.
        std::thread::sleep(Duration::from_millis(200).saturating_sub(started.elapsed()));
    }
}

fn store(args: &[String]) -> Result<(), Box<dyn Error>> {
    let url = env::var("FAULTKEEP_TEST_POSTGRES_URL")?;
    if args[0] == "leader" {
        let mut repository = PostgresRepository::connect(&url, StoreBounds::new(1, 1500, 3)?)?;
        let lease = repository.acquire_leader(args.get(1).ok_or("holder required")?, 0, 3000)?;
        println!(
            "{}",
            json!({"holder":lease.holder,"epoch":lease.fencing_epoch,"expires_at_ms":lease.expires_at_ms})
        );
        return Ok(());
    }
    let mut config: postgres::Config = url.parse()?;
    config.connect_timeout(Duration::from_secs(2));
    let mut db: Client = config.connect(NoTls)?;
    db.batch_execute("SET statement_timeout=1500")?;
    match args[0].as_str() {
        "init" => {
            // Demo intent record. Leadership comes from the production repository;
            // this small schema is explicitly not the full platform service API.
            db.batch_execute("CREATE TABLE IF NOT EXISTS journey_intent (singleton boolean PRIMARY KEY CHECK(singleton), revision text NOT NULL, version bigint NOT NULL); INSERT INTO journey_intent VALUES(true,'A',1) ON CONFLICT DO NOTHING")?;
            println!("{{\"initialized\":true}}");
        }
        "leader-state" => {
            let row = db.query_one("SELECT holder,fencing_epoch,expires_at>clock_timestamp() FROM leader_lease WHERE singleton=true", &[])?;
            println!(
                "{}",
                json!({"holder":row.get::<_,String>(0),"epoch":row.get::<_,i64>(1),"active":row.get::<_,bool>(2)})
            );
        }
        "get" => {
            let row = db.query_one(
                "SELECT revision,version FROM journey_intent WHERE singleton=true",
                &[],
            )?;
            println!(
                "{}",
                json!({"revision":row.get::<_,String>(0),"version":row.get::<_,i64>(1)})
            );
        }
        "set" => {
            let revision = args.get(1).ok_or("revision required")?;
            if !["A", "B", "BAD"].contains(&revision.as_str()) {
                return Err("unsupported demo revision".into());
            }
            let row=db.query_one("UPDATE journey_intent SET revision=$1,version=version+1 WHERE singleton=true RETURNING version",&[revision])?;
            println!(
                "{}",
                json!({"revision":revision,"version":row.get::<_,i64>(0)})
            );
        }
        "fence" => {
            let epoch: i64 = args.get(1).ok_or("epoch required")?.parse()?;
            let row=db.query_opt("SELECT holder FROM leader_lease WHERE singleton=true AND fencing_epoch=$1 AND expires_at>clock_timestamp()",&[&epoch])?;
            if row.is_none() {
                return Err("controller fenced".into());
            }
            println!("{{\"authorized\":true}}");
        }
        _ => return Err("unknown store operation".into()),
    }
    Ok(())
}
