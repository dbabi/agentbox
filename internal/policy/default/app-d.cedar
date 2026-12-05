@id("human-all") permit(principal is Agentbox::Human, action, resource);
@id("read") permit(principal is Agentbox::Agent, action in Agentbox::Action::"Read", resource)
  unless { resource is Agentbox::MemoryScope || resource is Agentbox::App };
@id("read-own-app") permit(principal is Agentbox::Agent, action in Agentbox::Action::"Read", resource is Agentbox::App) when { resource.owner == context.executor };
@id("memory-read") permit(principal is Agentbox::Agent, action == Agentbox::Action::"memory.read", resource is Agentbox::MemoryScope)
  when { resource.kind != "agent" || (resource has owner && resource.owner == context.executor) };
@id("own-inbox") permit(principal is Agentbox::Agent, action in [Agentbox::Action::"bus.inbox.read", Agentbox::Action::"bus.inbox.ack"],
  resource is Agentbox::Inbox) when { resource.owner == principal };
@id("message-linked") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.message.send", resource is Agentbox::Inbox)
  when { resource.peers.contains(principal) };
@id("task-get") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.get", resource is Agentbox::Task)
  when { (resource has executor && resource.executor == principal) || (resource has originatorAgent && resource.originatorAgent == principal) };
@id("safe-host-repo") permit(principal is Agentbox::Agent, action in Agentbox::Action::"Safe", resource) when { resource is Agentbox::Host || resource is Agentbox::Repo };
@id("safe-own-app") permit(principal is Agentbox::Agent, action in Agentbox::Action::"Safe", resource is Agentbox::App) when { resource.owner == context.executor };
@id("app-identical") permit(principal is Agentbox::Agent, action == Agentbox::Action::"app.deploy", resource is Agentbox::App)
  when { resource.owner == context.executor && !resource.manifestChanged && !resource.exposureChanged };
@id("file-own-app") permit(principal is Agentbox::Agent, action == Agentbox::Action::"file.write", resource is Agentbox::Path)
  when { resource.path like "/srv/*" && resource has app && resource.app.owner == context.executor };
@id("push-own-namespace") permit(principal is Agentbox::Agent, action == Agentbox::Action::"repo.push", resource is Agentbox::Repo);  // remote, namespace and policy enforced by floor + hook + rulesets
@id("approved-side-effects") permit(principal is Agentbox::Agent, action in Agentbox::Action::"SideEffect", resource) when { context.approved };
@id("memory-own") permit(principal is Agentbox::Agent, action in [Agentbox::Action::"memory.write", Agentbox::Action::"memory.forget"], resource is Agentbox::MemoryScope)
  when { resource.kind == "agent" && resource has owner && resource.owner == context.executor };
@id("memory-procedural-never") forbid(principal is Agentbox::Agent, action in [Agentbox::Action::"memory.write", Agentbox::Action::"memory.forget"], resource is Agentbox::MemoryScope)
  when { resource.kind == "procedural" };
// coordination: evaluated for the ACTOR only, plus the delegation capability check in agentboxd/rootd
@id("delegate") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.send", resource is Agentbox::Agent);
@id("task-executor") permit(principal is Agentbox::Agent, action in [Agentbox::Action::"bus.task.claim", Agentbox::Action::"bus.task.update"],
  resource is Agentbox::Task) when { resource has executor && resource.executor == principal };
@id("task-claim-board") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.claim", resource is Agentbox::Task)
  when { !(resource has executor) && resource has skill && principal.skills.contains(resource.skill) };
@id("task-cancel-originator") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.task.cancel", resource is Agentbox::Task)
  when { resource has originatorAgent && resource.originatorAgent == principal };
@id("lease-acquire") permit(principal is Agentbox::Agent, action == Agentbox::Action::"bus.lease.acquire", resource is Agentbox::Lease);
@id("lease-holder") permit(principal is Agentbox::Agent, action in [Agentbox::Action::"bus.lease.heartbeat", Agentbox::Action::"bus.lease.release"],
  resource is Agentbox::Lease) when { resource has holder && resource.holder == principal };
@id("hop-limit") forbid(principal, action == Agentbox::Action::"bus.task.send", resource) when { context.hop > 3 };
@id("tainted-ask") forbid(principal, action in Agentbox::Action::"SideEffect", resource)
  when { context.tainted && !context.approved && !context.workspaceBound };
@id("workspace-bound-memory-only") forbid(principal, action in Agentbox::Action::"SideEffect", resource)
  when { context.workspaceBound && !context.approved }
  unless { action in [Agentbox::Action::"memory.write", Agentbox::Action::"memory.forget"] };
@id("risk-ask") forbid(principal, action in Agentbox::Action::"SideEffect", resource) when { context.riskEscalated && !context.approved };
@id("budget-ask") forbid(principal, action in Agentbox::Action::"SideEffect", resource) when { context.budgetLeftCents <= 0 && !context.approved };
