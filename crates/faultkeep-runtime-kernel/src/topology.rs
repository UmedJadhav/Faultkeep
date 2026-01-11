//! Serialized actor ownership topology and lifecycle state machine.

use crate::actor::ActorId;
use crate::messaging::ActorAddress;
use crossbeam_channel::{Sender, bounded};
use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Instant;

macro_rules! topology_id {
    ($name:ident, $zero:ident) => {
        #[doc = concat!("Stable ", stringify!($name), " identity.")]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u64);
        impl $name {
            #[doc = concat!("Creates a non-zero ", stringify!($name), ".")]
            pub const fn new(value: u64) -> Result<Self, TopologyBuildError> {
                if value == 0 {
                    Err(TopologyBuildError::$zero)
                } else {
                    Ok(Self(value))
                }
            }
            /// Returns the numeric identity.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }
        }
    };
}

topology_id!(SystemId, ZeroSystemId);
topology_id!(SupervisorId, ZeroSupervisorId);
topology_id!(GroupId, ZeroGroupId);

/// Closed lifecycle state set for every topology node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    /// Defined but not started.
    Defined,
    /// Executing startup callbacks.
    Starting,
    /// Available for work.
    Running,
    /// Graceful shutdown is in progress.
    Draining,
    /// Graceful shutdown completed.
    Stopped,
    /// Startup, execution, or forced shutdown failed.
    Failed,
}

impl Lifecycle {
    /// Reports whether no further transitions are permitted.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

/// Identity of a node observed in lifecycle events and snapshots.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NodeId {
    /// Root system.
    System(SystemId),
    /// Supervisor child.
    Supervisor(SupervisorId),
    /// Actor group child.
    Group(GroupId),
    /// Actor process child.
    Actor(ActorAddress),
}

/// One completed lifecycle transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleEvent {
    /// Transitioned node.
    pub node: NodeId,
    /// Previous state.
    pub from: Lifecycle,
    /// New state.
    pub to: Lifecycle,
}

/// Policy for messages submitted before topology startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreStartPolicy {
    /// Reject every pre-start message.
    Reject,
    /// Buffer up to the fixed per-actor capacity.
    Buffer {
        /// Maximum messages retained for each actor.
        capacity: usize,
    },
}

/// Failure scope for an actor group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartStrategy {
    /// Restart only failed members.
    OneForOne,
    /// Restart every member when any member fails.
    OneForAll,
}

/// State source used for a restarted process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateRecovery {
    /// Construct state from a fresh factory.
    FreshFactory,
    /// Restore state from an explicitly configured checkpoint store.
    Checkpoint,
}

/// Treatment of messages queued for a failed process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueuedMessagePolicy {
    /// Discard queued messages at the incarnation boundary.
    Discard,
    /// Preserve queued messages for deliberate replay by the group owner.
    Preserve,
}

/// Restart behavior exposed by topology introspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupRestartPolicy {
    /// Members affected by one failure.
    pub strategy: RestartStrategy,
    /// State source for replacement processes.
    pub state: StateRecovery,
    /// Queued-message behavior at restart.
    pub queued_messages: QueuedMessagePolicy,
}

impl Default for GroupRestartPolicy {
    fn default() -> Self {
        Self {
            strategy: RestartStrategy::OneForOne,
            state: StateRecovery::FreshFactory,
            queued_messages: QueuedMessagePolicy::Discard,
        }
    }
}

/// Whether an idempotent lifecycle command changed state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandEffect {
    /// State changed.
    Applied,
    /// The requested end state was already reached.
    AlreadyApplied,
}

/// Graceful stop result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopOutcome {
    /// Every actor acknowledged graceful stop before the deadline.
    Graceful,
    /// At least one actor required forced cancellation.
    Escalated,
    /// The topology was already terminal.
    AlreadyTerminal,
}

/// Control instruction issued while stopping an actor process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopDirective {
    /// Request orderly completion before the monotonic deadline.
    Graceful {
        /// Latest permitted completion time.
        deadline: Instant,
    },
    /// Cancel the actor after orderly completion was rejected or expired.
    Cancel,
}

/// Builder used to define the complete topology before startup.
pub struct TopologyBuilder<M> {
    system: SystemNode<M>,
    policy: PreStartPolicy,
    supervisors: HashSet<SupervisorId>,
    groups: HashSet<GroupId>,
    actors: HashSet<ActorId>,
    callback: Arc<dyn Fn(LifecycleEvent) + Send + Sync>,
}

impl<M> TopologyBuilder<M> {
    /// Creates a topology builder with its immutable pre-start policy.
    pub fn new(system_id: SystemId, policy: PreStartPolicy) -> Result<Self, TopologyBuildError> {
        if matches!(policy, PreStartPolicy::Buffer { capacity: 0 }) {
            return Err(TopologyBuildError::ZeroPreStartCapacity);
        }
        Ok(Self {
            system: SystemNode {
                id: system_id,
                state: Lifecycle::Defined,
                terminal_events: 0,
                supervisors: Vec::new(),
            },
            policy,
            supervisors: HashSet::new(),
            groups: HashSet::new(),
            actors: HashSet::new(),
            callback: Arc::new(|_| {}),
        })
    }

    /// Installs a callback invoked after each transition lock is released.
    #[must_use]
    pub fn on_transition<F>(mut self, callback: F) -> Self
    where
        F: Fn(LifecycleEvent) + Send + Sync + 'static,
    {
        self.callback = Arc::new(callback);
        self
    }

    /// Adds a supervisor owned by the system.
    pub fn add_supervisor(&mut self, id: SupervisorId) -> Result<(), TopologyBuildError> {
        if !self.supervisors.insert(id) {
            return Err(TopologyBuildError::DuplicateSupervisor(id));
        }
        self.system.supervisors.push(SupervisorNode {
            id,
            state: Lifecycle::Defined,
            terminal_events: 0,
            groups: Vec::new(),
        });
        Ok(())
    }

    /// Adds a group and creates exactly `redundancy` actor processes with `factory`.
    pub fn add_group<F>(
        &mut self,
        supervisor: SupervisorId,
        id: GroupId,
        redundancy: usize,
        factory: F,
    ) -> Result<(), TopologyBuildError>
    where
        F: FnMut(usize) -> ActorAddress,
    {
        self.add_group_with_policy(
            supervisor,
            id,
            redundancy,
            GroupRestartPolicy::default(),
            factory,
        )
    }

    /// Adds a group with an explicit, introspectable restart policy.
    pub fn add_group_with_policy<F>(
        &mut self,
        supervisor: SupervisorId,
        id: GroupId,
        redundancy: usize,
        policy: GroupRestartPolicy,
        mut factory: F,
    ) -> Result<(), TopologyBuildError>
    where
        F: FnMut(usize) -> ActorAddress,
    {
        if redundancy == 0 {
            return Err(TopologyBuildError::ZeroRedundancy);
        }
        if self.groups.contains(&id) {
            return Err(TopologyBuildError::DuplicateGroup(id));
        }
        let parent_index = self
            .system
            .supervisors
            .iter()
            .position(|node| node.id == supervisor)
            .ok_or(TopologyBuildError::UnknownSupervisor(supervisor))?;
        let mut actors = Vec::with_capacity(redundancy);
        let mut new_ids = HashSet::with_capacity(redundancy);
        for index in 0..redundancy {
            let address = factory(index);
            if self.actors.contains(&address.id) || !new_ids.insert(address.id) {
                return Err(TopologyBuildError::DuplicateActor(address.id));
            }
            actors.push(ActorNode {
                address,
                state: Lifecycle::Defined,
                terminal_events: 0,
                prestart: VecDeque::new(),
            });
        }
        self.groups.insert(id);
        self.actors.extend(new_ids);
        self.system.supervisors[parent_index]
            .groups
            .push(GroupNode {
                id,
                policy,
                state: Lifecycle::Defined,
                terminal_events: 0,
                actors,
            });
        Ok(())
    }

    /// Freezes the definition into a serialized lifecycle owner.
    pub fn build(self) -> Result<Topology<M>, TopologyBuildError>
    where
        M: Send + 'static,
    {
        Ok(Topology {
            policy: self.policy,
            owner: OwnerTask::start(self.system)?,
            callback: self.callback,
        })
    }
}

struct SystemNode<M> {
    id: SystemId,
    state: Lifecycle,
    terminal_events: u8,
    supervisors: Vec<SupervisorNode<M>>,
}
struct SupervisorNode<M> {
    id: SupervisorId,
    state: Lifecycle,
    terminal_events: u8,
    groups: Vec<GroupNode<M>>,
}
struct GroupNode<M> {
    id: GroupId,
    policy: GroupRestartPolicy,
    state: Lifecycle,
    terminal_events: u8,
    actors: Vec<ActorNode<M>>,
}
struct ActorNode<M> {
    address: ActorAddress,
    state: Lifecycle,
    terminal_events: u8,
    prestart: VecDeque<M>,
}

type OwnerCommand<M> = Box<dyn FnOnce(&mut SystemNode<M>) + Send + 'static>;

struct OwnerTask<M> {
    sender: Option<Sender<OwnerCommand<M>>>,
    worker: Option<JoinHandle<()>>,
}

impl<M> OwnerTask<M>
where
    M: Send + 'static,
{
    fn start(mut state: SystemNode<M>) -> Result<Self, TopologyBuildError> {
        let (sender, receiver) = bounded::<OwnerCommand<M>>(64);
        let worker = thread::Builder::new()
            .name("faultkeep-topology".to_owned())
            .spawn(move || {
                while let Ok(command) = receiver.recv() {
                    command(&mut state);
                }
            })
            .map_err(|_| TopologyBuildError::OwnerUnavailable)?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
        })
    }

    fn call<R, F>(&self, operation: F) -> Result<R, OwnerTaskError>
    where
        R: Send + 'static,
        F: FnOnce(&mut SystemNode<M>) -> R + Send + 'static,
    {
        let (response_sender, response_receiver) = bounded(1);
        let command = Box::new(move |state: &mut SystemNode<M>| {
            let result = operation(state);
            let _ = response_sender.send(result);
        });
        self.sender
            .as_ref()
            .ok_or(OwnerTaskError)?
            .send(command)
            .map_err(|_| OwnerTaskError)?;
        response_receiver.recv().map_err(|_| OwnerTaskError)
    }
}

impl<M> Drop for OwnerTask<M> {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct OwnerTaskError;

/// Serialized owner of a complete actor topology.
pub struct Topology<M> {
    policy: PreStartPolicy,
    owner: OwnerTask<M>,
    callback: Arc<dyn Fn(LifecycleEvent) + Send + Sync>,
}

impl<M> Topology<M>
where
    M: Send + 'static,
{
    /// Buffers or rejects a pre-start message according to the immutable policy.
    pub fn enqueue_prestart(
        &self,
        target: ActorAddress,
        message: M,
    ) -> Result<usize, PreStartError<M>> {
        let policy = self.policy;
        self.owner
            .call(move |system| {
                if system.state != Lifecycle::Defined {
                    return Err(PreStartError::NotDefined(message));
                }
                let Some(actor) = find_actor_mut(system, target) else {
                    return Err(PreStartError::UnknownActor(message));
                };
                match policy {
                    PreStartPolicy::Reject => Err(PreStartError::Rejected(message)),
                    PreStartPolicy::Buffer { capacity } if actor.prestart.len() == capacity => {
                        Err(PreStartError::Full(message))
                    }
                    PreStartPolicy::Buffer { .. } => {
                        actor.prestart.push_back(message);
                        Ok(actor.prestart.len())
                    }
                }
            })
            .unwrap_or(Err(PreStartError::OwnerClosed))
    }

    /// Starts parents before their children. Repeated calls are idempotent.
    pub fn start(&self) -> Result<CommandEffect, TransitionError> {
        let (effect, events) = self
            .owner
            .call(|system| {
                if system.state == Lifecycle::Running {
                    return Ok((CommandEffect::AlreadyApplied, Vec::new()));
                }
                if system.state != Lifecycle::Defined {
                    return Err(TransitionError::Invalid {
                        current: system.state,
                        command: LifecycleCommand::Start,
                    });
                }
                let mut events = Vec::new();
                transition_system(system, Lifecycle::Starting, &mut events);
                transition_system(system, Lifecycle::Running, &mut events);
                for supervisor in &mut system.supervisors {
                    transition_supervisor(supervisor, Lifecycle::Starting, &mut events);
                    transition_supervisor(supervisor, Lifecycle::Running, &mut events);
                    for group in &mut supervisor.groups {
                        transition_group(group, Lifecycle::Starting, &mut events);
                        transition_group(group, Lifecycle::Running, &mut events);
                        for actor in &mut group.actors {
                            transition_actor(actor, Lifecycle::Starting, &mut events);
                            transition_actor(actor, Lifecycle::Running, &mut events);
                        }
                    }
                }
                Ok((CommandEffect::Applied, events))
            })
            .map_err(|_| TransitionError::OwnerClosed)??;
        self.emit(events);
        Ok(effect)
    }

    /// Stops children before parents, escalating actors rejected by `stop_actor`.
    pub fn stop_with<F>(
        &self,
        deadline: Instant,
        mut stop_actor: F,
    ) -> Result<StopOutcome, TransitionError>
    where
        F: FnMut(ActorAddress, StopDirective) -> bool,
    {
        let addresses = self
            .owner
            .call(|system| {
                if system.state.is_terminal() {
                    return Ok(None);
                }
                if system.state != Lifecycle::Running {
                    return Err(TransitionError::Invalid {
                        current: system.state,
                        command: LifecycleCommand::Stop,
                    });
                }
                Ok(Some(
                    system
                        .supervisors
                        .iter()
                        .rev()
                        .flat_map(|supervisor| supervisor.groups.iter().rev())
                        .flat_map(|group| group.actors.iter().rev())
                        .map(|actor| actor.address)
                        .collect::<Vec<_>>(),
                ))
            })
            .map_err(|_| TransitionError::OwnerClosed)??;
        let Some(addresses) = addresses else {
            return Ok(StopOutcome::AlreadyTerminal);
        };
        let mut results = HashMap::with_capacity(addresses.len());
        for address in addresses {
            let graceful = Instant::now() < deadline
                && stop_actor(address, StopDirective::Graceful { deadline });
            if !graceful {
                let _ = stop_actor(address, StopDirective::Cancel);
            }
            results.insert(address, graceful);
        }
        let (events, outcome) = self
            .owner
            .call(move |system| {
                if system.state.is_terminal() {
                    return Ok((Vec::new(), StopOutcome::AlreadyTerminal));
                }
                if system.state != Lifecycle::Running {
                    return Err(TransitionError::Invalid {
                        current: system.state,
                        command: LifecycleCommand::Stop,
                    });
                }
                let mut events = Vec::new();
                let mut escalated = false;
                for supervisor in system.supervisors.iter_mut().rev() {
                    let mut supervisor_failed = false;
                    for group in supervisor.groups.iter_mut().rev() {
                        let mut group_failed = false;
                        for actor in group.actors.iter_mut().rev() {
                            transition_actor(actor, Lifecycle::Draining, &mut events);
                            let graceful = results.get(&actor.address).copied().unwrap_or(false);
                            transition_actor(
                                actor,
                                if graceful {
                                    Lifecycle::Stopped
                                } else {
                                    Lifecycle::Failed
                                },
                                &mut events,
                            );
                            group_failed |= !graceful;
                        }
                        escalated |= group_failed;
                        supervisor_failed |= group_failed;
                        transition_group(group, Lifecycle::Draining, &mut events);
                        transition_group(
                            group,
                            if group_failed {
                                Lifecycle::Failed
                            } else {
                                Lifecycle::Stopped
                            },
                            &mut events,
                        );
                    }
                    transition_supervisor(supervisor, Lifecycle::Draining, &mut events);
                    transition_supervisor(
                        supervisor,
                        if supervisor_failed {
                            Lifecycle::Failed
                        } else {
                            Lifecycle::Stopped
                        },
                        &mut events,
                    );
                }
                transition_system(system, Lifecycle::Draining, &mut events);
                transition_system(
                    system,
                    if escalated {
                        Lifecycle::Failed
                    } else {
                        Lifecycle::Stopped
                    },
                    &mut events,
                );
                Ok((
                    events,
                    if escalated {
                        StopOutcome::Escalated
                    } else {
                        StopOutcome::Graceful
                    },
                ))
            })
            .map_err(|_| TransitionError::OwnerClosed)??;
        self.emit(events);
        Ok(outcome)
    }

    /// Stops immediately-successful child processes before their parents.
    pub fn stop(&self, deadline: Instant) -> Result<StopOutcome, TransitionError> {
        self.stop_with(deadline, |_, directive| {
            matches!(directive, StopDirective::Graceful { .. })
        })
    }

    /// Forces every nonterminal node to `Failed`, children before parents.
    pub fn kill(&self) -> Result<CommandEffect, TransitionError> {
        let (effect, events) = self
            .owner
            .call(|system| {
                if system.state.is_terminal() {
                    return (CommandEffect::AlreadyApplied, Vec::new());
                }
                let mut events = Vec::new();
                for supervisor in system.supervisors.iter_mut().rev() {
                    for group in supervisor.groups.iter_mut().rev() {
                        for actor in group.actors.iter_mut().rev() {
                            transition_actor(actor, Lifecycle::Failed, &mut events);
                        }
                        transition_group(group, Lifecycle::Failed, &mut events);
                    }
                    transition_supervisor(supervisor, Lifecycle::Failed, &mut events);
                }
                transition_system(system, Lifecycle::Failed, &mut events);
                (CommandEffect::Applied, events)
            })
            .map_err(|_| TransitionError::OwnerClosed)?;
        self.emit(events);
        Ok(effect)
    }

    /// Drains buffered pre-start messages after the actor reaches `Running`.
    pub fn take_prestart(&self, target: ActorAddress) -> Result<Vec<M>, TransitionError> {
        self.owner
            .call(move |system| {
                if system.state != Lifecycle::Running {
                    return Err(TransitionError::Invalid {
                        current: system.state,
                        command: LifecycleCommand::TakePreStart,
                    });
                }
                let actor =
                    find_actor_mut(system, target).ok_or(TransitionError::UnknownActor(target))?;
                Ok(actor.prestart.drain(..).collect())
            })
            .map_err(|_| TransitionError::OwnerClosed)?
    }

    /// Returns one atomic, fully consistent topology snapshot.
    pub fn snapshot(&self) -> Result<TopologySnapshot, TransitionError> {
        self.owner
            .call(|system| {
                let mut nodes = Vec::new();
                nodes.push(snapshot_node(
                    NodeId::System(system.id),
                    system.state,
                    system.terminal_events,
                    0,
                    None,
                ));
                for supervisor in &system.supervisors {
                    nodes.push(snapshot_node(
                        NodeId::Supervisor(supervisor.id),
                        supervisor.state,
                        supervisor.terminal_events,
                        0,
                        None,
                    ));
                    for group in &supervisor.groups {
                        nodes.push(snapshot_node(
                            NodeId::Group(group.id),
                            group.state,
                            group.terminal_events,
                            0,
                            Some(group.policy),
                        ));
                        for actor in &group.actors {
                            nodes.push(snapshot_node(
                                NodeId::Actor(actor.address),
                                actor.state,
                                actor.terminal_events,
                                actor.prestart.len(),
                                None,
                            ));
                        }
                    }
                }
                TopologySnapshot { nodes }
            })
            .map_err(|_| TransitionError::OwnerClosed)
    }

    fn emit(&self, events: Vec<LifecycleEvent>) {
        for event in events {
            (self.callback)(event);
        }
    }
}

/// Atomic topology view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologySnapshot {
    /// Parent-before-child node list.
    pub nodes: Vec<NodeSnapshot>,
}

/// State of one topology node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeSnapshot {
    /// Node identity.
    pub id: NodeId,
    /// Current lifecycle state.
    pub state: Lifecycle,
    /// Number of emitted terminal transitions.
    pub terminal_events: u8,
    /// Buffered pre-start messages for actor nodes.
    pub prestart_messages: usize,
    /// Group restart behavior for group nodes.
    pub restart_policy: Option<GroupRestartPolicy>,
}

fn snapshot_node(
    id: NodeId,
    state: Lifecycle,
    terminal_events: u8,
    prestart_messages: usize,
    restart_policy: Option<GroupRestartPolicy>,
) -> NodeSnapshot {
    NodeSnapshot {
        id,
        state,
        terminal_events,
        prestart_messages,
        restart_policy,
    }
}

fn find_actor_mut<M>(
    system: &mut SystemNode<M>,
    target: ActorAddress,
) -> Option<&mut ActorNode<M>> {
    system
        .supervisors
        .iter_mut()
        .flat_map(|node| &mut node.groups)
        .flat_map(|node| &mut node.actors)
        .find(|node| node.address == target)
}

fn push_transition(
    events: &mut Vec<LifecycleEvent>,
    node: NodeId,
    state: &mut Lifecycle,
    terminal_events: &mut u8,
    to: Lifecycle,
) {
    if *state == to {
        return;
    }
    let from = *state;
    *state = to;
    if to.is_terminal() && !from.is_terminal() {
        *terminal_events = terminal_events.saturating_add(1);
    }
    events.push(LifecycleEvent { node, from, to });
}

fn transition_system<M>(node: &mut SystemNode<M>, to: Lifecycle, events: &mut Vec<LifecycleEvent>) {
    push_transition(
        events,
        NodeId::System(node.id),
        &mut node.state,
        &mut node.terminal_events,
        to,
    );
}
fn transition_supervisor<M>(
    node: &mut SupervisorNode<M>,
    to: Lifecycle,
    events: &mut Vec<LifecycleEvent>,
) {
    push_transition(
        events,
        NodeId::Supervisor(node.id),
        &mut node.state,
        &mut node.terminal_events,
        to,
    );
}
fn transition_group<M>(node: &mut GroupNode<M>, to: Lifecycle, events: &mut Vec<LifecycleEvent>) {
    push_transition(
        events,
        NodeId::Group(node.id),
        &mut node.state,
        &mut node.terminal_events,
        to,
    );
}
fn transition_actor<M>(node: &mut ActorNode<M>, to: Lifecycle, events: &mut Vec<LifecycleEvent>) {
    push_transition(
        events,
        NodeId::Actor(node.address),
        &mut node.state,
        &mut node.terminal_events,
        to,
    );
}

/// Lifecycle command used in typed transition errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleCommand {
    /// Start the ownership tree.
    Start,
    /// Gracefully stop the tree.
    Stop,
    /// Drain buffered pre-start messages.
    TakePreStart,
}

/// Invalid lifecycle command error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionError {
    /// Command is not legal from the current state.
    Invalid {
        /// Current root lifecycle state.
        current: Lifecycle,
        /// Rejected command.
        command: LifecycleCommand,
    },
    /// No actor with the exact identity and incarnation exists.
    UnknownActor(ActorAddress),
    /// The serialized owner task is no longer available.
    OwnerClosed,
}

/// Pre-start message admission error preserving ownership.
#[derive(Debug)]
pub enum PreStartError<M> {
    /// Topology policy rejects pre-start messages.
    Rejected(M),
    /// The per-actor pre-start buffer is full.
    Full(M),
    /// The topology is no longer in its defined state.
    NotDefined(M),
    /// No exact target actor process exists.
    UnknownActor(M),
    /// The serialized owner task is no longer available.
    OwnerClosed,
}

/// Topology definition error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopologyBuildError {
    /// System identity must be non-zero.
    ZeroSystemId,
    /// Supervisor identity must be non-zero.
    ZeroSupervisorId,
    /// Group identity must be non-zero.
    ZeroGroupId,
    /// Buffered pre-start capacity must be non-zero.
    ZeroPreStartCapacity,
    /// Every group must contain at least one actor process.
    ZeroRedundancy,
    /// Supervisor identity was repeated.
    DuplicateSupervisor(SupervisorId),
    /// Group identity was repeated.
    DuplicateGroup(GroupId),
    /// Stable actor identity was repeated.
    DuplicateActor(ActorId),
    /// Group parent does not exist.
    UnknownSupervisor(SupervisorId),
    /// The serialized owner task could not be started.
    OwnerUnavailable,
}

impl fmt::Display for TopologyBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl Error for TopologyBuildError {}
impl fmt::Display for TransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl Error for TransitionError {}
impl<M> fmt::Display for PreStartError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("pre-start message was not buffered")
    }
}
impl<M: fmt::Debug> Error for PreStartError<M> {}
