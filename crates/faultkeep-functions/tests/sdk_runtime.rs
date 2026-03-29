//! Runtime-backed Rust SDK adapter tests.

use faultkeep_functions::model::{FunctionId, FunctionRevisionId, InvocationId};
use faultkeep_functions::protocol::WorkerInvocation;
use faultkeep_functions::sdk::{
    FunctionActorMessage, RuntimeWorkerDispatcher, WorkerTimeoutAction,
};
use faultkeep_runtime_kernel::actor::ActorId;
use faultkeep_runtime_kernel::async_actor::{
    Actor, ActorContext, AsyncActorConfig, Incarnation, spawn_async_actor,
};
use faultkeep_runtime_kernel::completion_backend::{
    BackendChoice, CapabilityReport, SelectedBackend, select_backend,
};
use faultkeep_runtime_kernel::executor::{Executor, ExecutorConfig};
use faultkeep_runtime_kernel::placement::{
    CpuId, CpuSet, MachineTopology, NumaNode, NumaNodeId, PlacementPolicy, ThreadRole,
    resolve_placement,
};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc::{self, Sender};

struct RecordingActor(Sender<FunctionActorMessage>);

impl Actor for RecordingActor {
    type Message = FunctionActorMessage;
    type Error = Infallible;
    type Run = Pin<Box<dyn Future<Output = Result<(), Self::Error>> + Send>>;

    fn run(self, mut context: ActorContext<Self::Message>) -> Self::Run {
        Box::pin(async move {
            while let Some(message) = context.recv().await {
                let done = matches!(message, FunctionActorMessage::Cancel { .. });
                let _ = self.0.send(message);
                if done {
                    break;
                }
            }
            Ok(())
        })
    }
}

fn invocation() -> WorkerInvocation {
    WorkerInvocation {
        invocation_id: InvocationId("invocation-1".into()),
        function_id: FunctionId("function-1".into()),
        revision_id: FunctionRevisionId("revision-1".into()),
        worker_generation: 7,
        controller_epoch: 8,
        node_session_epoch: 9,
        protocol_major: 1,
        protocol_minor: 2,
    }
}

#[test]
fn adapter_dispatches_to_actor_and_enforces_cooperative_timeout() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 4 }).expect("executor");
    let (messages, received) = mpsc::channel();
    let (actor, join) = spawn_async_actor(
        &executor,
        ActorId::new(1).expect("actor id"),
        Incarnation::new(1).expect("incarnation"),
        AsyncActorConfig::new(2).expect("mailbox"),
        move || RecordingActor(messages.clone()),
    )
    .expect("actor");

    let cpus = CpuSet::new([CpuId::new(0), CpuId::new(1)]).expect("cpus");
    let node = NumaNodeId::new(4);
    let topology = MachineTopology {
        allowed_cpus: cpus.clone(),
        nodes: vec![NumaNode {
            id: node,
            cpus,
            distances: BTreeMap::from([(node, 10)]),
        }],
    }
    .validate()
    .expect("topology");
    let placement = resolve_placement(
        &topology,
        &PlacementPolicy::RequireNode(node),
        None,
        ThreadRole::Workload,
    )
    .expect("placement");
    let backend = select_backend(
        BackendChoice::Auto,
        &CapabilityReport {
            ring_available: true,
            kernel_release: Some("supported".into()),
            missing_opcodes: Vec::new(),
            missing_features: Vec::new(),
            failure: None,
            published_kernel: true,
        },
    )
    .expect("backend");
    assert_eq!(backend, SelectedBackend::IoUring);

    let request = invocation();
    let id = request.invocation_id.clone();
    let mut dispatcher = RuntimeWorkerDispatcher::new(actor, backend, placement);
    dispatcher
        .dispatch(request, vec![1, 2, 3], 10, 0, 5)
        .expect("dispatch");
    assert_eq!(dispatcher.backend(), SelectedBackend::IoUring);
    assert_eq!(dispatcher.placement().node, Some(node));
    assert!(matches!(
        received.recv().expect("invoke"),
        FunctionActorMessage::Invoke {
            deadline_ms: 10,
            ..
        }
    ));
    assert_eq!(
        dispatcher
            .enforce_timeout(&id, 7, 9)
            .expect("before deadline"),
        WorkerTimeoutAction::None
    );
    assert_eq!(
        dispatcher.enforce_timeout(&id, 7, 10).expect("cancel"),
        WorkerTimeoutAction::CancellationRequested
    );
    assert!(
        matches!(received.recv().expect("cancel"), FunctionActorMessage::Cancel { invocation_id } if invocation_id == id)
    );
    assert!(join.join().is_ok());
    executor.shutdown().expect("shutdown");
}

#[test]
fn adapter_returns_generation_termination_after_grace() {
    let executor = Executor::new(ExecutorConfig { max_tasks: 2 }).expect("executor");
    let (messages, _received) = mpsc::channel();
    let (actor, join) = spawn_async_actor(
        &executor,
        ActorId::new(2).expect("actor id"),
        Incarnation::new(1).expect("incarnation"),
        AsyncActorConfig::new(1).expect("mailbox"),
        move || RecordingActor(messages.clone()),
    )
    .expect("actor");
    let cpus = CpuSet::new([CpuId::new(0)]).expect("cpus");
    let placement = resolve_placement(
        &MachineTopology {
            allowed_cpus: cpus.clone(),
            nodes: vec![NumaNode {
                id: NumaNodeId::new(0),
                cpus,
                distances: BTreeMap::new(),
            }],
        },
        &PlacementPolicy::Any,
        None,
        ThreadRole::Workload,
    )
    .expect("placement");
    let id = invocation().invocation_id.clone();
    let mut dispatcher =
        RuntimeWorkerDispatcher::new(actor.clone(), SelectedBackend::Epoll, placement);
    dispatcher
        .dispatch(invocation(), Vec::new(), 10, 0, 5)
        .expect("dispatch");
    assert_eq!(
        dispatcher.enforce_timeout(&id, 7, 15).expect("terminate"),
        WorkerTimeoutAction::TerminateGeneration {
            worker_generation: 7
        }
    );
    actor.stop().expect("stop");
    assert!(join.join().is_ok());
    executor.shutdown().expect("shutdown");
}
