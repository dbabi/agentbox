<!-- Code generated from internal/ops/registry.go by go generate; DO NOT EDIT. -->
# Op registry

Every op, from `internal/ops/registry.go` (ARCHITECTURE.md §5.1, §5.3). Args and outputs show their audit class when it is not `keep` (§9), and their kind (below) after a colon: an arg must pass its kind, and an output with a kind is one a task sees.

Registry digest: `a9e6fb0d010cd7f72bbd9ed8d8d11b96aad9732b82255efd1b014e4b770fcf93`. It is the hex SHA-256 over each file a release ships in `gen/`, as its name, NUL, its bytes and NUL. `pending.get` carries it, and the laptop CLI signs only a P whose digest is its own (§5.4).

| Op | Class | Cedar group | Resource | Args | Outputs | Signature | Bound inputs | Rollback coverage | Reversible | Taints output | Workspace-bindable | Reaches rootd | Batch and quote | Free text | Resolution |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `agent.add` | admin | n/a |  | name, diskBytes? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `agent.attach` | admin | n/a |  | name, workspace, ackControlChanges? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `agent.remove` | admin | n/a |  | name |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `agent.skills.set` | admin | n/a |  | agent, skills |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `app.deploy` | live | SideEffect | App from `app` | app: app, context: context | digest: digest | always | CAS digest; base digest; manifest hash | previous image |  |  |  | yes | quotable; CAS binder |  | owned |
| `app.logs` | read | Read | App from `app` | app: app, lines?: number | log (hash) | none | n/a | n/a |  | yes |  | yes |  |  | owned |
| `app.remove` | live | SideEffect | App from `app` | app: app |  | always | app ID | previous image |  |  |  | yes | quotable; always exact |  | owned |
| `app.restart` | Safe | Safe | App from `app` | app: app |  | none | app ID | none |  |  |  | yes | quotable; always exact |  | owned |
| `app.rollback` | live | SideEffect | App from `app` | app: app, imageDigest: digest |  | always | app ID; image digest | previous image |  |  |  | yes | quotable; always exact |  | owned |
| `app.start` | Safe | Safe | App from `app` | app: app |  | none | app ID | none |  |  |  | yes | quotable; always exact |  | owned |
| `app.status` | read | Read | App from `app` | app: app | state: appstate, image?: digest, previous?: digest, context?: digest, exposure: exposure, deployedAt?: count, updatedAt: count | none | n/a | n/a |  |  |  | yes |  |  | owned |
| `app.stop` | Safe | Safe | App from `app` | app: app |  | none | app ID | none |  |  |  | yes | quotable; always exact |  | owned |
| `approver.add` | admin | n/a |  | name, sshPub |  | always | name; SSH public key; fingerprint | n/a |  |  |  | yes |  |  |  |
| `approver.remove` | admin | n/a |  | name |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `apps.base.add` | admin | n/a |  | ref |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `apps.base.remove` | admin | n/a |  | ref |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `apps.stop` | admin | n/a |  | agent: agent, app: app |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `ask.batch` | live | SideEffect | Host | shape, ops (members) |  | always | each member's bound inputs; the member H list | per member |  |  |  | yes |  |  |  |
| `ask.quote` | read | Read | Host | ops (members) |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `ask.status` | read | Read | Host | id?, waitMs? |  | none | n/a | n/a |  |  |  | yes |  |  | owned |
| `attach.login` | admin | n/a |  | name, value (drop) |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `attach.logout` | admin | n/a |  | name |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `attach.rescan` | admin | n/a |  | name, ackRestart | hits?, tasks? | none | n/a | n/a |  |  |  | yes |  |  |  |
| `budget.set` | admin | n/a |  | budgets?, task?, asks? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `bus.agents.list` | read | Read | Host |  |  | none | n/a | n/a |  |  |  |  |  |  |  |
| `bus.inbox.ack` | coordination | Coordination | Inbox | messageId |  | none | n/a | none |  |  |  |  |  |  | owned |
| `bus.inbox.read` | read | Coordination | Inbox | raise? |  | none | n/a | n/a |  |  |  |  |  |  |  |
| `bus.lease.acquire` | coordination | Coordination | Lease from `resource` | resource, ttlMs |  | none | n/a | none |  |  |  |  |  |  |  |
| `bus.lease.heartbeat` | coordination | Coordination | Lease from `resource` | resource, epoch, ttlMs |  | none | n/a | none |  |  |  |  |  |  | owned |
| `bus.lease.release` | coordination | Coordination | Lease from `resource` | resource, epoch |  | none | n/a | none |  |  |  |  |  |  | owned |
| `bus.message.send` | coordination | Coordination | Inbox from `to` | to, taskId?, parts |  | none | n/a | none |  |  |  |  |  | parts |  |
| `bus.task.cancel` | coordination | Coordination | Task from `taskId` | taskId |  | none | n/a | none |  |  |  |  |  |  | shared |
| `bus.task.claim` | coordination | Coordination | Task from `taskId` | taskId |  | none | n/a | none |  |  |  | yes |  |  | shared |
| `bus.task.get` | read | Coordination | Task from `taskId` | taskId, raise? |  | none | n/a | n/a |  |  |  |  |  |  | shared |
| `bus.task.send` | coordination | Coordination | Agent from `to` | to?, skills?, message, deadline?, asks? |  | none | n/a | none |  |  |  | yes |  | message |  |
| `bus.task.update` | coordination | Coordination | Task from `taskId` | taskId, state, message?, artifacts? |  | none | n/a | none |  |  |  |  |  | message, artifacts | shared |
| `cache.purge` | admin | n/a |  | agent |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `disk.usage` | read | Read | Host |  |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `egress.allow` | admin | n/a |  | svc?, agent?, host?, port?, entry?, ackSecrets? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `egress.remove` | admin | n/a |  | svc?, agent?, host?, port?, entry? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `file.write` | live | SideEffect | Path from `path` | path: path, content (hash) |  | if tainted | content hash | CAS-revert | yes |  |  | yes | quotable; CAS binder | content | owned |
| `gh.issue.comment` | live | SideEffect | Repo from `remote` | remote, number, body (hash) | remote: remote, id?, url? | always | body hash (op marker included); gh_node_id | none (external) |  |  |  | yes | quotable; always exact | body | owned |
| `gh.issue.read` | read | Read | Host | remote, number | issue (hash) | none | n/a | n/a |  | yes |  | yes |  |  | owned |
| `gh.pr.comment` | live | SideEffect | Repo from `remote` | remote, number, body (hash) | remote: remote, id?, url? | always | body hash (op marker included); gh_node_id | none (external) |  |  |  | yes | batch push+reply; quotable; always exact | body | owned |
| `gh.pr.create` | live | SideEffect | Repo from `remote` | remote, head, base, title (hash), body (hash) | remote: remote, headOid: oid, number?, url? | always | head OID; body hash (op marker included); gh_node_id | none (external) |  |  |  | yes | batch push+pr; quotable | title, body | owned |
| `gh.pr.read` | read | Read | Host | remote, number | pr (hash) | none | n/a | n/a |  | yes |  | yes |  |  | owned |
| `go.private.set` | admin | n/a |  | agent, patterns |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `memory.forget` | agentboxd | SideEffect | MemoryScope from `factId` | factId |  | if tainted | fact ID | logical | yes |  | yes |  | quotable; always exact |  | owned |
| `memory.purge` | admin | n/a |  | factId |  | always | fact ID; body hash | none |  |  |  | yes |  |  |  |
| `memory.read` | read | Read | MemoryScope from `scope` | scope, query?, raise? |  | none | n/a | n/a |  |  |  |  |  | query |  |
| `memory.review` | admin | n/a |  | factId, decision, bodyHash |  | always | fact ID; body hash | none |  |  |  | yes |  |  |  |
| `memory.write` | agentboxd | SideEffect | MemoryScope from `scope` | scope, title (hash), body (hash), ttlDays? |  | if tainted | body hash | logical | yes |  | yes |  | quotable; always exact | title, body |  |
| `net.allow_domain` | live | SideEffect | Domain from `host` | host, port, reason | alreadyAllowed?: bool | always | host:port; agent; the workspace credential count | none |  |  |  | yes | quotable; always exact | reason |  |
| `onfailure.set` | admin | n/a |  | agent?: agent, cli? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `op.resolve` | admin | n/a |  | id, outcome |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `os.generations` | read | Read | Host |  | generations: generations | none | n/a | n/a |  |  |  | yes |  |  |  |
| `os.pkg.install` | os | SideEffect | Package from `packages` | packages: pkgspecs | gen: number | always | closure + .deb hashes; base gen; dpkg-status hash; end state | full OS |  |  |  | yes | quotable; CAS binder |  |  |
| `os.pkg.remove` | os | SideEffect | Package from `packages` | packages: packages | gen: number | always | closure + .deb hashes; base gen; dpkg-status hash; end state | full OS |  |  |  | yes | quotable; CAS binder |  |  |
| `os.plan` | admin | n/a |  | target, args, now?, noReboot?, reinstall? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `os.rollback` | os | SideEffect | Generation from `gen` | gen: number | gen: number | always | gen ID; kernel; boot entry; base gen | full OS |  |  |  | yes | quotable |  |  |
| `os.unit.disable` | os | SideEffect | Unit from `unit` | unit: unit | gen: number | always | unit name; base gen; dpkg-status hash | full OS |  |  |  | yes | quotable |  |  |
| `os.unit.enable` | os | SideEffect | Unit from `unit` | unit: unit | gen: number | always | unit name; base gen; dpkg-status hash | full OS |  |  |  | yes | quotable |  |  |
| `os.update` | os | SideEffect | Host (human only) |  | gen: number | unless the closure is inside the signed update.policy delta | closure + .deb hashes; base; updatePolicyDigest | full OS |  |  |  | yes | CAS binder |  |  |
| `passkey.confirm` | admin | n/a |  | regId | credIdHash | always | regId; credIdHash; coseKeyHash; createdAt; aaguid | n/a |  |  |  | yes |  |  |  |
| `passkey.register` | admin | n/a |  | name | regId, url, expiresAt | none | n/a | n/a |  |  |  | yes |  |  |  |
| `passkey.revoke` | admin | n/a |  | id | denied | none | n/a | n/a |  |  |  | yes |  |  |  |
| `pending.deny` | admin | n/a |  | id, strike?, all? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `phone.setup` | admin | n/a |  | rotateToken? | box, token (drop) | none | n/a | n/a |  |  |  | yes |  |  |  |
| `pkg.search` | read | Read | Host | query: query | packages: pkgrows | none | n/a | n/a |  |  |  | yes |  | query |  |
| `policy.set` | admin | n/a |  | policy (hash) | policyDigest | none | n/a | n/a |  |  |  | yes |  |  |  |
| `procedural.set` | admin | n/a |  | body |  | none | n/a | n/a |  |  |  | yes |  | body |  |
| `push.policy.set` | admin | n/a |  | remote, policy |  | to set allow; off is unsigned | remote ID; owner; remote_url; gh_node_id; visibility; policy | n/a |  |  |  | yes |  |  |  |
| `remote.set` | admin | n/a |  | id, agent, project, url | nodeId, visibility | none | n/a | n/a |  |  |  | yes |  |  |  |
| `repo.create` | Safe | Safe | Host, Repo | name |  | none | n/a | none |  |  |  | yes | quotable; always exact |  |  |
| `repo.merge` | live | SideEffect | Repo from `p` | p, srcOid, dstOid | oid: oid, tainted | always | source and target OIDs | revert commit |  |  |  | yes | quotable |  | owned |
| `repo.push` | live | SideEffect | Repo from `remote` | remote, ref, oid | remote: remote, oid: oid | unless a standing push policy covers a private remote and the task is clean | OID; remote_url; gh_node_id | none |  |  |  | yes | batch push+pr, push+reply; quotable |  | owned |
| `secret.set` | admin | n/a |  | name, value (drop) |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `system.info` | read | Read | Host |  | release: release, arch: arch, appBases: bases | none | n/a | n/a |  |  |  | yes |  |  |  |
| `taint.clear` | admin | n/a |  | subject, contentId |  | always | contentId; the subject's taint epoch; for workspace: the dependency report's SHA-256 and its high-risk count | none |  |  |  | yes |  |  |  |
| `update.policy.set` | admin | n/a |  | policy |  | to set delta; off is unsigned | policy; reboot; rules | n/a |  |  |  | yes |  |  |  |
| `workbench.add_package` | os | SideEffect | Package from `packages` | packages: packages | image: digest | always | closure + .deb hashes; base image digest | full OS |  |  |  | yes | quotable; CAS binder |  |  |
| `workbench.plan` | admin | n/a |  | agent: agent, packages: packages |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `workbench.rollback` | admin | n/a |  | agent: agent, taskImage? |  | none | n/a | n/a |  |  |  | yes |  |  |  |
| `workspace.restore` | live | SideEffect | WorkspaceSnap from `id` | id |  | always | snapshot ID; snapshot taint; tree digest; diff digest vs current | workspace | yes |  |  | yes | quotable |  | owned |
| `workspace.snapshot` | Safe | Safe | Host, Repo |  | id: snapshot | none | n/a | none |  |  |  | yes | quotable; always exact |  |  |

## Approval templates

Each op a human can approve: the template's lines in order, `a` an arg and `b` a bound input, each with its kind; the footer, which repeats the named fields (the bound one where an arg has the same name); and the target, the args two related asks share (§5.4). Every arg that is not free text and every bound key has a line. A list has a line for each item, in its kind's column order, or one line `none` when it is empty; no list goes in a footer or a target. Each op's bound inputs are exactly its template's, in the `bound` schemas of `gen/ops.schema.json`.

| Op | Fields | Footer | Target |
|---|---|---|---|
| `app.deploy` | a app (app), a context (context), b app (app), b appId (count), b new (bool), b casDigest (digest), b baseDigest (digest), b manifestHash (digest), b containerfileDigest (digest), b port (port), b exposure (exposure), b egressAdded (hostports), b egressRemoved (hostports), b secretsFound (count), b serviceReused (ident, optional), b containerfile (text), b diff (text) | app, new, casDigest, port, exposure, secretsFound, serviceReused | app |
| `app.remove` | a app (app), b app (app), b appId (number) | app | app |
| `app.restart` | a app (app), b appId (number) |  | app |
| `app.rollback` | a app (app), a imageDigest (digest), b app (app), b appId (number), b imageDigest (digest), b fromDigest (digest) | app, imageDigest, fromDigest | app |
| `app.start` | a app (app), b appId (number) |  | app |
| `app.stop` | a app (app), b appId (number) |  | app |
| `approver.add` | a name (ident), a sshPub (sshkey), b name (ident), b sshPub (sshkey), b fingerprint (fingerprint) | name, fingerprint |  |
| `file.write` | a path (path), b path (path), b app (app), b appId (number), b contentSha256 (digest), b contentLen (count), b previousSha256 (prevdigest), b previousLen (count), b diff (text) | path, previousSha256 | path |
| `gh.issue.comment` | a remote (remote), a number (number), b remote (remote), b remoteUrl (ident), b visibility (ident), b ghNodeId (ident), b project (ident), b number (number), b marker (ident), b bodySha256 (digest) | remoteUrl, visibility, number | remote, number |
| `gh.pr.comment` | a remote (remote), a number (number), b remote (remote), b remoteUrl (ident), b visibility (ident), b ghNodeId (ident), b project (ident), b number (number), b marker (ident), b bodySha256 (digest) | remoteUrl, visibility, number | remote, number |
| `gh.pr.create` | a remote (remote), a head (ref), a base (ident), b remote (remote), b remoteUrl (ident), b visibility (ident), b ghNodeId (ident), b project (ident), b ref (ref), b base (ident), b oid (oid), b marker (ident), b bodySha256 (digest) | remoteUrl, visibility, ref, base, oid | remote, head, base |
| `net.allow_domain` | a host (host), a port (port), b host (host), b port (port), b agent (agent), b secrets (count) | host, port, agent, secrets | host, port |
| `os.pkg.install` | a packages (pkgspecs), b closureHash (digest), b entries (entries), b debs (debs), b baseGen (number), b baseDpkg (digest), b endStateDigest (digest), b lists (lists), b snapshot (ident) | closureHash, baseGen |  |
| `os.pkg.remove` | a packages (packages), b closureHash (digest), b entries (entries), b debs (debs), b baseGen (number), b baseDpkg (digest), b endStateDigest (digest), b lists (lists), b snapshot (ident) | closureHash, baseGen |  |
| `os.rollback` | a gen (number), b gen (number), b kernel (ident), b entry (ident), b baseGen (number) | gen, kernel, baseGen | gen |
| `os.unit.disable` | a unit (unit), b unit (unit), b baseGen (number), b baseDpkg (digest) | unit, baseGen | unit |
| `os.unit.enable` | a unit (unit), b unit (unit), b baseGen (number), b baseDpkg (digest) | unit, baseGen | unit |
| `os.update` | b closureHash (digest), b entries (entries), b debs (debs), b baseGen (number), b baseDpkg (digest), b endStateDigest (digest), b lists (lists), b snapshot (ident), b inDelta (bool) | closureHash, baseGen, inDelta |  |
| `passkey.confirm` | a regId (ident), b regId (ident), b credIdHash (digest), b coseKeyHash (digest), b createdAt (number), b aaguid (ident) | regId, credIdHash, aaguid |  |
| `push.policy.set` | a remote (remote), a policy (ident), b remoteId (remote), b owner (agent), b remoteUrl (ident), b ghNodeId (ident), b visibility (ident), b policy (ident) | remoteId, remoteUrl, visibility, policy |  |
| `repo.create` | a name (ident), b agent (agent), b project (ident) | agent, project | name |
| `repo.merge` | a p (ident), a srcOid (oid), a dstOid (oid), b project (ident), b srcOid (oid), b dstOid (oid, optional) | project, srcOid, dstOid | p |
| `repo.push` | a remote (remote), a ref (ref), a oid (oid), b remote (remote), b remoteUrl (ident), b visibility (ident), b ghNodeId (ident), b project (ident), b ref (ref), b oid (oid) | remoteUrl, visibility, ref, oid | remote, ref |
| `update.policy.set` | a policy (ident), b policy (ident), b reboot (ident), b rules (release) | policy, reboot, rules |  |
| `workbench.add_package` | a packages (packages), b packages (packages), b closureHash (digest), b entries (entries), b debs (debs), b baseImage (digest), b snapshot (ident) | closureHash, baseImage |  |
| `workspace.restore` | a id (snapshot), b agent (agent), b createdBy (task), b kind (ident), b snapshotTaint (count), b afterTaint (count), b preRestore (snapshot), b treeDigest (digest), b currentDigest (digest), b controlPaths (count), b deletes (count), b adds (count), b changes (count), b diff (text) | id, afterTaint, controlPaths, deletes |  |
| `workspace.snapshot` | b agent (agent), b snapshot (snapshot) |  |  |

## Kinds

The grammar each template field's value passes before a human sees it, each arg with a kind passes before any check reads it, and each output with a kind passes before a task sees it. An optional template field may be empty, and renders as `none`.

| Kind | Grammar |
|---|---|
| `agent` | `^[a-z][a-z0-9-]{0,31}$` |
| `app` | `^[a-z][a-z0-9]{0,31}$` |
| `appstate` | `^(building\|running\|stopped\|failed)$` |
| `arch` | `^(amd64\|arm64)$` |
| `bases` | at most 16 strings, each `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?/[a-z0-9]+((\.\|_\|__\|-+)[a-z0-9]+)*(/[a-z0-9]+((\.\|_\|__\|-+)[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$`; <registry>/<repo>[:<tag>]@sha256:<hex> |
| `bool` | `true` or `false` |
| `context` | `^(\.\|[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*)$`; "." or 1 to 16 components of at most 128 bytes, none starting with a dot |
| `count` | an integer from 0 to 9007199254740991 |
| `debs` | at most 1024 objects of exactly file `^[a-z0-9][a-z0-9+.-]{1,62}_[A-Za-z0-9.+~%-]{1,255}_[a-z0-9][a-z0-9-]{0,31}\.deb$`, size an integer from 1 to 9007199254740991, algo `^(sha512\|sha256)$`, hash `^[0-9a-f]{64}([0-9a-f]{64})?$`; the hash is 128 hex digits for sha512, 64 for sha256 |
| `digest` | `^[0-9a-f]{64}$` |
| `entries` | 1 to 1024 objects of exactly op `^(Inst\|Remv)$`, package `^[a-z0-9][a-z0-9+.-]{1,62}$`, arch `^[a-z0-9][a-z0-9-]{0,31}$`, old `^([A-Za-z0-9.+~:-]{1,255})?$`, version `^([A-Za-z0-9.+~:-]{1,255})?$`, suite `^([a-z0-9][a-z0-9.-]{0,63}/[a-z0-9][a-z0-9.-]{0,63})?$`, key `^([0-9A-F]{40}([0-9A-F]{24})?)?$`; an Inst has a version, a suite and a key, and a Remv an old version and none of them |
| `exposure` | `^(none\|tailnet\|service)$` |
| `fingerprint` | `^SHA256:[A-Za-z0-9+/]{43}$`; unpadded strict base64 of a 32-byte SHA-256 |
| `generations` | at most 64 objects of exactly gen an integer from 1 to 9007199254740991, kernel `^[0-9][A-Za-z0-9.+~_-]{0,63}$`, committed a boolean, booted a boolean |
| `host` | `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$` |
| `hostport` | `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?:[1-9][0-9]{0,4}$`; host:port, the port 1 to 65535 |
| `hostports` | at most 16 strings, each `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?:[1-9][0-9]{0,4}$`; sorted, unique, each port 1 to 65535 |
| `ident` | `^[A-Za-z0-9_./][A-Za-z0-9_./:@+=-]{0,254}$` |
| `lists` | 1 to 16 keys, each `^[a-z0-9][a-z0-9.-]{0,63}/[a-z0-9][a-z0-9.-]{0,63}$`, each to a string `^[0-9a-f]{64}$`; each archive/suite to the SHA-256 of its InRelease |
| `number` | an integer from 1 to 9007199254740991 |
| `oid` | `^[0-9a-f]{40}([0-9a-f]{24})?$` |
| `packages` | 1 to 64 strings, each `^[a-z0-9][a-z0-9+.-]{1,62}$`; sorted, unique |
| `path` | `^/srv/[a-z][a-z0-9]{0,31}(/[!-.0-~]{1,255})+$`; no . or .. component |
| `pkgrows` | at most 50 objects of exactly name `^[a-z0-9][a-z0-9+.-]{1,62}$`, version `^[A-Za-z0-9.+~:-]{1,255}$`, arch `^[a-z0-9][a-z0-9-]{0,31}$`, suite `^[a-z0-9][a-z0-9.-]{0,63}/[a-z0-9][a-z0-9.-]{0,63}$` |
| `pkgspecs` | 1 to 64 strings, each `^[a-z0-9][a-z0-9+.-]{1,62}(=[A-Za-z0-9.+~:-]{1,255})?$`; sorted, unique, no package named twice |
| `port` | an integer from 1 to 65535 |
| `prevdigest` | `^([0-9a-f]{64}\|absent)$` |
| `query` | `^[a-z0-9][a-z0-9+.-]{0,63}$` |
| `ref` | `^refs/heads/[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$`; no '..' or '//', and no trailing '/', '.' or '.lock' |
| `release` | `^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$` |
| `remote` | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `snapshot` | `^snap_[0-7][0-9A-HJKMNP-TV-Z]{25}$` |
| `sshkey` | `^(ssh-ed25519\|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{4,684}={0,2}$`; strict base64 of at most 512 bytes |
| `task` | `^task_[0-7][0-9A-HJKMNP-TV-Z]{25}$` |
| `text` | `{sha256, len}`: 64 lowercase hex and an integer from 0 to 9007199254740991 |
| `unit` | `^[A-Za-z0-9:_.@-]{1,240}\.(service\|socket\|timer\|path\|mount\|target)$` |

Deputy hosts (`deputyHosts`, §5.3): `proxy.golang.org`, `sum.golang.org`.

## Protected floor

What no OS change may take from the box, signed or not (§3.3, §5.3), from `internal/ops/protected.go`. A name that ends in `*` is a prefix. No file, flag or budget key changes a list, so a change needs a new release.

| List | What the floor refuses | Entries |
|---|---|---|
| Protected packages | their removal, but for old kernels in an `os.update`; and in an `os.pkg.*` or `workbench.add_package` closure, any change of them | `linux-image-*`, `linux-modules-*`, `systemd*`, `udev`, `dracut*`, `grub*`, `shim*`, `cryptsetup*`, `clevis*`, `tpm2-tools`, `nftables`, `podman`, `crun`, `openssh-server`, `sudo`, `sudo-rs`, `coreutils`, `rust-coreutils`, `coreutils-from-*`, `tailscale`, `minisign`, `kdump-tools`, `agentbox*`, `apt`, `btrfs-progs`, `uidmap`, `dbus-user-session`, `git`, `ntfy`, `llama.cpp-tools`, `catatonit` |
| Protected units | any `enable`, `disable`, `mask` or `unmask`, and a build that changes their state | `agentbox*`, `nftables.service`, `ssh.service`, `ssh.socket`, `tailscaled.service`, `systemd-journald.service`, `systemd-resolved.service` |
| Masked units | an `enable` or an `unmask`, and a build that changes their state | `apt-daily.timer`, `apt-daily-upgrade.timer`, `nftables.service`, `snapd.socket`, `snapd.service`, `snapd.seeded.service`, `snapd.snap-repair.timer`, `lxd-installer.socket`, `secureboot-db.service`, `grub2-common.service`, `grub-initrd-fallback.service`, `llama-server.service`, `debug-shell.service` |
| Masked units of every user's own systemd | a build that changes their state | `podman-auto-update.service`, `podman-auto-update.timer` |

It also refuses the removal of a package the base marks `Essential` or `Protected`, every downgrade and every purge, a package from an origin that may not give it, an unsigned kernel and `kdump-tools`. An admin's `agentbox os plan` and root's `os apply` meet the same floor.
