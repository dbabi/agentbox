// Package ops is the one operation registry (ARCHITECTURE.md §5.1, §5.3): every op is declared once here, and the Cedar
// schema, the JSON schemas, the MCP tool descriptors and the docs table are generated from it (`go generate`). rootd and
// agentboxd run Check at startup and refuse to start when the generated files on the box don't match this table.
package ops

// Class is the op's floor class, the §5.3 "Class" column.
type Class string

const (
	Read      Class = "read"
	Coord     Class = "coordination"
	Safe      Class = "Safe"
	Live      Class = "live"
	OS        Class = "os"
	Agentboxd Class = "agentboxd" // memory.write and memory.forget: agentboxd's own floor (§8)
	Admin     Class = "admin"     // humans on rootd-admin.sock, authorized by SO_PEERCRED; not Cedar-gated
)

// Group is the Cedar parent action (Appendix D). Admin ops have none.
type Group string

const (
	GRead       Group = "Read"
	GSafe       Group = "Safe"
	GSideEffect Group = "SideEffect"
	GCoord      Group = "Coordination"
)

// Sig is the signature requirement.
type Sig string

const (
	SigNone    Sig = "none"
	SigTainted Sig = "if tainted"
	SigAlways  Sig = "always"
	SigPolicy  Sig = "unless a standing push policy covers a private remote and the task is clean"
	SigDelta   Sig = "unless the closure is inside the signed update.policy delta"
	SigAllow   Sig = "to set allow; off is unsigned"  // push.policy.set: a standing policy lets pushes run unsigned (§5.3)
	SigDeltaOn Sig = "to set delta; off is unsigned"  // update.policy.set: a signed delta lets nightlies run unsigned (§3.3)
	SigRelease Sig = "to release; reject is unsigned" // memory.review: a release lets other tasks read the fact (§8)
)

// Coverage is the rollback coverage, the §5.3 "Rollback coverage" column.
type Coverage string

const (
	CovNA       Coverage = "n/a"
	CovNone     Coverage = "none"
	CovExternal Coverage = "none (external)"
	CovLogical  Coverage = "logical"
	CovWS       Coverage = "workspace"
	CovCAS      Coverage = "CAS-revert"
	CovOS       Coverage = "full OS"
	CovImage    Coverage = "previous image"
	CovRevert   Coverage = "revert commit"
	CovMember   Coverage = "per member"
)

// Audit is a field's audit class (§9): keep is logged verbatim, hash becomes {sha256, len}, drop is removed.
type Audit string

const (
	Keep Audit = "keep"
	Hash Audit = "hash"
	Drop Audit = "drop"
	// Members marks an array of other ops, each item {name, args}: each member's args take the classes of op name's own
	// schema (§9 "args (classes applied)"), so no member's hash or drop field is logged verbatim.
	Members Audit = "members"
)

// Field is one arg or output. Type is a JSON schema type. Kind, when set, is its grammar: ValidateArgs refuses an arg
// that fails it, before a hash-class one is hashed, and an output with one is agentbox's, or what agentbox kept of
// another agent (§7, §8), which the in-task check passes only in it (CheckResult).
type Field struct {
	Name  string
	Type  string
	Opt   bool
	Audit Audit
	Kind  Kind
}

func str(n string) Field        { return Field{Name: n, Type: "string", Audit: Keep} }
func num(n string) Field        { return Field{Name: n, Type: "integer", Audit: Keep} }
func flag(n string) Field       { return Field{Name: n, Type: "boolean", Audit: Keep} }
func list(n string) Field       { return Field{Name: n, Type: "array", Audit: Keep} }
func obj(n string) Field        { return Field{Name: n, Type: "object", Audit: Keep} }
func members(n string) Field    { return Field{Name: n, Type: "array", Audit: Members} }
func (f Field) opt() Field      { f.Opt = true; return f }
func (f Field) hash() Field     { f.Audit = Hash; return f }
func (f Field) drop() Field     { f.Audit = Drop; return f }
func (f Field) is(k Kind) Field { f.Kind = k; return f }
func fields(f ...Field) []Field { return f }

// Op is one registry entry. Every field but Name, Desc, Args and Out (which the other generated files carry) is in
// gen/ops.schema.json's x-agentbox-ops, so every registry edit changes Digest.
type Op struct {
	Name  string `json:"-"`
	Desc  string `json:"-"` // the MCP tool description after the ask-cost line
	Class Class  `json:"class"`
	Group Group  `json:"group,omitempty"`
	Human bool   `json:"human,omitempty"` // principal Human only (os.update); otherwise Agent and Human

	// Resource builder: the Cedar entity types and the arg the resource is resolved from ("" = the Host, or the caller).
	Resource     []string `json:"resource,omitempty"`
	ResourceFrom string   `json:"resourceFrom,omitempty"`

	Args, Out []Field  `json:"-"`
	Bound     []string `json:"bound,omitempty"` // the immutable-input binder: what goes into H
	Sig       Sig      `json:"sig"`
	Rollback  Coverage `json:"rollback"`

	Reversible        bool `json:"reversible,omitempty"`        // the only input to phone eligibility (§5.4)
	TaintsOutput      bool `json:"taintsOutput,omitempty"`      // a read whose output agentbox doesn't generate (§5.3)
	WorkspaceBindable bool `json:"workspaceBindable,omitempty"` // §8
	Rootd             bool `json:"rootd,omitempty"`             // reaches rootd; false means agentboxd alone executes it
	Hidden            bool `json:"hidden,omitempty"`            // no agent's tool list has it, since nothing runs it yet; a call is refused as before

	// Batch and quote fields (§5.1), set from the lists in ask.go.
	Batch     []string `json:"batch,omitempty"`     // the ask.batch shapes the op can be a member of
	Quotable  bool     `json:"quotable,omitempty"`  // ask.quote may price it
	Exact     bool     `json:"exact,omitempty"`     // a quote can always compute its cost from its own inputs
	CASBinder bool     `json:"casBinder,omitempty"` // its binder writes CAS at admission

	// Free text, resolution and the approval template (§5.2, §5.4), set from the tables in templates.go.
	FreeText   []string      `json:"freeText,omitempty"`   // the agent-text args, shown only under untrusted text
	Resolution Resolution    `json:"resolution,omitempty"` // how the resolver finds the item the op names
	Fields     []RenderField `json:"fields,omitempty"`     // the template's labeled lines, in order
	Critical   []string      `json:"critical,omitempty"`   // the footer: field names, the bound one where an arg has the name too
	Target     []string      `json:"target,omitempty"`     // the arg fields two related asks share (§5.4 step 5)

	// Codes are the denial codes an op an agent may call can get back in this release, set from outcomes.go (§5.6, X-G2).
	Codes []string `json:"codes,omitempty"`
}

var (
	host   = []string{"Host"}
	app    = []string{"App"}
	repo   = []string{"Repo"}
	task   = []string{"Task"}
	lease  = []string{"Lease"}
	inbox  = []string{"Inbox"}
	mscope = []string{"MemoryScope"}
)

func rd(name, desc string, res []string, from string, args ...Field) Op {
	return Op{Name: name, Desc: desc, Class: Read, Group: GRead, Resource: res, ResourceFrom: from, Args: args, Sig: SigNone, Rollback: CovNA, Rootd: true}
}

func coord(name, desc string, res []string, from string, args ...Field) Op {
	return Op{Name: name, Desc: desc, Class: Coord, Group: GCoord, Resource: res, ResourceFrom: from, Args: args, Sig: SigNone, Rollback: CovNone}
}

func admin(name string, sig Sig, args ...Field) Op {
	return Op{Name: name, Class: Admin, Args: args, Sig: sig, Rollback: CovNA, Rootd: true}
}

// signed gives a signed admin op its bound inputs and rollback coverage (§5.3).
func (o Op) signed(cov Coverage, bound ...string) Op { o.Bound, o.Rollback = bound, cov; return o }

func (o Op) out(f ...Field) Op { o.Out = f; return o }

func agentboxd(o Op) Op { o.Rootd = false; return o }

func hidden(o Op) Op { o.Hidden = true; return o }

func taints(o Op, out ...Field) Op { o.TaintsOutput, o.Out = true, out; return o }

// ghCommentOut is a gh.*.comment's outputs: remote is agentbox's, id and url GitHub's (§5.3 Op outputs).
var ghCommentOut = fields(str("remote").is(KindRemote), num("id").opt(), str("url").opt())

// genOut is an os op's output: the generation it built (§5.3 Op outputs).
var genOut = fields(num("gen").is(KindNumber))

// OSPlanTargets are the ops os.plan stores a human-started P for or runs at once (#740). Their args are keep class
// with no free text, so os.plan's args, which hold a target's, log whole (§9).
var OSPlanTargets = []string{"os.pkg.install", "os.pkg.remove", "os.rollback", "os.unit.disable", "os.unit.enable", "os.update"}

// Registry is every op in §5.3, sorted by name for review; generation sorts again.
var Registry = withCodes(withTemplates(withAskFields([]Op{
	admin("agent.add", SigNone, str("name"), num("diskBytes").opt()),
	// each ack is the digest of the changes it accepts: to control paths, and to dependencies (#453)
	admin("agent.attach", SigNone, str("name"), str("workspace"), str("ackControlChanges").opt(), str("ackDependencyChanges").opt().is(KindDigest)),
	admin("agent.remove", SigNone, str("name")),
	admin("agent.skills.set", SigNone, str("agent"), list("skills")),
	// a deploy that changes nothing signed runs unsigned (§5.2), but every one that changes its context, and so its CAS
	// digest, asks: the rule and the tool say it always asks, so no agent plans on a deploy that runs unasked
	{Name: "app.deploy", Desc: "Build and deploy one of your apps, or a new one, from a context dir in your workspace, offline, from CAS.",
		Class: Live, Group: GSideEffect, Resource: app, ResourceFrom: "app", Args: fields(str("app").is(KindApp), str("context").is(KindContext)),
		Out: fields(str("digest").is(KindDigest)), Bound: []string{"CAS digest", "base digest", "manifest hash"}, Sig: SigAlways, Rollback: CovImage,
		Rootd: true},
	taints(rd("app.logs", "Read the redacted logs of one of your apps. The output taints this task.", app, "app", str("app").is(KindApp),
		num("lines").opt().is(KindNumber)), list("log").hash()),
	{Name: "app.remove", Desc: "Remove one of your registered apps.", Class: Live, Group: GSideEffect, Resource: app, ResourceFrom: "app",
		Args: fields(str("app").is(KindApp)), Bound: []string{"app ID"}, Sig: SigAlways, Rollback: CovImage, Rootd: true},
	{Name: "app.restart", Desc: "Restart one of your registered apps.", Class: Safe, Group: GSafe, Resource: app, ResourceFrom: "app",
		Args: fields(str("app").is(KindApp)), Bound: []string{"app ID"}, Sig: SigNone, Rollback: CovNone, Rootd: true},
	{Name: "app.rollback", Desc: "Roll one of your apps back to a kept image digest.", Class: Live, Group: GSideEffect, Resource: app, ResourceFrom: "app",
		Args: fields(str("app").is(KindApp), str("imageDigest").is(KindDigest)), Bound: []string{"app ID", "image digest"}, Sig: SigAlways,
		Rollback: CovImage, Rootd: true},
	{Name: "app.start", Desc: "Start one of your registered apps.", Class: Safe, Group: GSafe, Resource: app, ResourceFrom: "app",
		Args: fields(str("app").is(KindApp)), Bound: []string{"app ID"}, Sig: SigNone, Rollback: CovNone, Rootd: true},
	// the app row's agentbox-written fields (#746): context is its CAS context digest
	rd("app.status", "Show the status of one of your apps.", app, "app", str("app").is(KindApp)).out(str("state").is(KindAppState),
		str("image").opt().is(KindDigest), str("previous").opt().is(KindDigest), str("context").opt().is(KindDigest), str("exposure").is(KindExposure),
		num("deployedAt").opt().is(KindCount), num("updatedAt").is(KindCount)),
	{Name: "app.stop", Desc: "Stop one of your registered apps.", Class: Safe, Group: GSafe, Resource: app, ResourceFrom: "app",
		Args: fields(str("app").is(KindApp)), Bound: []string{"app ID"}, Sig: SigNone, Rollback: CovNone, Rootd: true},
	admin("apps.base.add", SigNone, str("ref")),                                     // pulls and checks the base first (#173)
	admin("apps.base.remove", SigNone, str("ref")),                                  // never the release's own base (#173)
	admin("apps.stop", SigNone, str("agent").is(KindAgent), str("app").is(KindApp)), // through the audit outbox (#752)
	// signed, or any agentbox-admin login could add its own key and approve everything (§5.3 Admin trust)
	admin("approver.add", SigAlways, str("name"), str("sshPub")).signed(CovNA, "name", "SSH public key", "fingerprint"),
	admin("approver.remove", SigNone, str("name")),
	{Name: "ask.batch", Desc: "Submit a push and its PR, or, on a private remote, a push and its replies to one PR, as one ask. " +
		"A reply batch takes the PR number from your prompt or gh.pr.read (a tainting read), never from ask.status. " +
		"If an ask is denied or your budget is spent, stop at the local branch and report.", Class: Live, Group: GSideEffect,
		Resource: host, Args: fields(str("shape"), members("ops")), Bound: []string{"each member's bound inputs", "the member H list"},
		Sig: SigAlways, Rollback: CovMember, Rootd: true},
	rd("ask.quote", "Quote what 1 to 8 ops would cost this task before acting. Quote your whole plan once. "+
		"Reasons are coarse: signed covers every signed cause. No agent-wide cap is reported.", host, "", members("ops")),
	rd("ask.status", "Show this task's asks and taint; with id, that ask's state. waitMs (at most 25000) waits for a change. "+
		"Wait for an ask with this, or end the task normally: the ask stays open. If your tool calls can't wait 25 s, "+
		"run agentbox ask wait <id> in the shell instead.", host, "", str("id").opt(), num("waitMs").opt()),
	admin("attach.login", SigNone, str("name"), str("value").drop()), // a person's own Claude login, for attach sessions only (#370)
	admin("attach.logout", SigNone, str("name")),                     // back to the box's API key (#370)
	func() Op {
		o := admin("attach.rescan", SigNone, str("name"), flag("ackRestart"))
		o.Out = fields(num("hits").opt(), list("tasks").opt()) // the token scan's hit count, or the leftover tasks it lifted
		return o
	}(),
	rd("bus.agents.list", "List the names of the agents on this box.", host, "").out(list("agents").is(KindAgentRows)), // rootd has the agents (#953)
	agentboxd(Op{Name: "bus.inbox.ack", Desc: "Acknowledge a message in your inbox.", Class: Coord, Group: GCoord, Resource: inbox,
		Args: fields(str("messageId").is(KindMessage)), Sig: SigNone, Rollback: CovNone}),
	agentboxd(Op{Name: "bus.inbox.read", Desc: "Read your inbox. The oldest messages without an acknowledgement come first, and bus.inbox.ack makes " +
		"room for the next ones. waitMs waits for a change. Tainted messages taint this task first, so a clean task gets no message of a tainted " +
		"one unless it passes raise: true.", Class: Read, Group: GCoord, Resource: inbox,
		Args: fields(flag("raise").opt().is(KindBool), num("waitMs").opt().is(KindWaitMs)), Out: fields(list("messages").hash().is(KindBusMessages)),
		Sig: SigNone, Rollback: CovNA}),
	// hidden until the issue that builds them: the leases #972, the claim #971
	hidden(coord("bus.lease.acquire", "Acquire an advisory lease (repo:<p>:main).", lease, "resource", str("resource"), num("ttlMs"))),
	hidden(coord("bus.lease.heartbeat", "Extend a lease you hold.", lease, "resource", str("resource"), num("epoch"), num("ttlMs"))),
	hidden(coord("bus.lease.release", "Release a lease you hold.", lease, "resource", str("resource"), num("epoch"))),
	coord("bus.message.send", "Send a message to an agent linked to you by a live task.", inbox, "to", str("to").is(KindAgent),
		str("taskId").opt().is(KindTask), list("parts").hash().is(KindParts)).out(str("messageId").is(KindMessage)),
	agentboxd(Op{Name: "bus.task.cancel", Desc: "Cancel a task you originated.", Class: Coord, Group: GCoord, Resource: task, ResourceFrom: "taskId",
		Args: fields(str("taskId").is(KindTask)), Out: fields(str("state").is(KindBusState)), Sig: SigNone, Rollback: CovNone}),
	func() Op {
		o := hidden(coord("bus.task.claim", "Claim a task from the skills board, or one sent to you.", task, "taskId", str("taskId")))
		o.Rootd = true // rootd records the delegation capability at a skills: claim (§7)
		return o
	}(),
	agentboxd(Op{Name: "bus.task.get", Desc: "Get a task you execute or originated. waitMs waits for a change. To wait longer than one call can, run " +
		"agentbox bus wait <task id> in the shell. A task you sent stops when yours ends. A tainted child result taints this task first, so a clean " +
		"task skips it unless it passes raise: true: a finished task with no text may need that.", Class: Read, Group: GCoord, Resource: task,
		ResourceFrom: "taskId", Args: fields(str("taskId").is(KindTask), flag("raise").opt().is(KindBool), num("waitMs").opt().is(KindWaitMs)),
		Out: fields(obj("task").hash().is(KindBusTask)), Sig: SigNone, Rollback: CovNA}),
	func() Op {
		o := coord("bus.task.send", "Send a task to an agent. It sees only this message, not your files or repositories. For a review of your code, "+
			"send to your own agent, which works in the same workspace, with another cli for a second opinion. The task stops when yours ends. To "+
			"wait for it longer than one call of bus.task.get can, run agentbox bus wait <task id> in the shell.", []string{"Agent"}, "to",
			str("to").is(KindAgent), obj("message").hash().is(KindBusMessage), str("cli").opt().is(KindCLI), num("deadline").opt().is(KindTime),
			num("asks").opt().is(KindAsks)).out(str("taskId").is(KindTask), num("deadline").is(KindTime))
		o.Rootd = true // rootd writes the delegations row
		return o
	}(),
	coord("bus.task.update", "Update your own task: its state, with a message or artifacts. It is only for a task that another task sent. "+
		"TASK_STATE_COMPLETED and TASK_STATE_FAILED end your task at once.", task, "taskId", str("taskId").is(KindTask), str("state").is(KindUpdateState),
		obj("message").opt().hash().is(KindBusMessage), list("artifacts").opt().hash().is(KindArtifacts)).out(str("state").is(KindBusState)),
	// budgets: an integer per key, from the CLI's budgets.toml, which audit logs; task and asks: one task's ask budget
	// agentbox export (#117): recoveryPub is the SHA-256 of the public key that the file is encrypted to, manifest that of the file's
	// list of all it holds. Only rootd's own stream call of that name asks for it, and runs it
	admin("box.export", SigAlways, str("recoveryPub").is(KindDigest)).signed(CovNone, "recoveryPub", "manifest", "agents", "bytes"),
	admin("budget.set", SigNone, obj("budgets").opt(), str("task").opt(), num("asks").opt()),
	admin("cache.purge", SigNone, str("agent")),
	rd("disk.usage", "Show disk usage and quotas.", host, ""),
	// a human's edit of an egress list on rootd-admin.sock, audited: svc and entry for the brokers' service.list, at once;
	// agent, host and port for a proxy list, where a grant is a human-started net.allow_domain P an approver signs (#359)
	admin("egress.allow", SigNone, str("svc").opt(), str("agent").opt(), str("host").opt(), num("port").opt(), str("entry").opt(), num("ackSecrets").opt()),
	admin("egress.remove", SigNone, str("svc").opt(), str("agent").opt(), str("host").opt(), num("port").opt(), str("entry").opt()),
	{Name: "file.write", Desc: "Write a file under /srv/<your app>/.", Class: Live, Group: GSideEffect, Resource: []string{"Path"}, ResourceFrom: "path",
		Args: fields(str("path").is(KindPath), str("content").hash()), Bound: []string{"content hash"}, Sig: SigTainted, Rollback: CovCAS, Reversible: true,
		Rootd: true},
	taints(rd("gh.issue.read", "Read a GitHub issue on one of your remotes. The output taints this task.", host, "", str("remote"), num("number")),
		obj("issue").hash()),
	{Name: "gh.issue.comment", Desc: "Comment on a GitHub issue on one of your remotes.", Class: Live, Group: GSideEffect, Resource: repo, ResourceFrom: "remote",
		Args: fields(str("remote"), num("number"), str("body").hash()), Out: ghCommentOut, Bound: []string{"body hash (op marker included)", "gh_node_id"},
		Sig: SigAlways, Rollback: CovExternal, Rootd: true},
	{Name: "gh.pr.comment", Desc: "Comment on a pull request on one of your remotes.", Class: Live, Group: GSideEffect, Resource: repo, ResourceFrom: "remote",
		Args: fields(str("remote"), num("number"), str("body").hash()), Out: ghCommentOut, Bound: []string{"body hash (op marker included)", "gh_node_id"},
		Sig: SigAlways, Rollback: CovExternal, Rootd: true},
	{Name: "gh.pr.create", Desc: "Open a pull request from a pushed agent/<you>/* ref.", Class: Live, Group: GSideEffect, Resource: repo, ResourceFrom: "remote",
		Args: fields(str("remote"), str("head"), str("base"), str("title").hash(), str("body").hash()),
		// remote and headOid are agentbox's; number and url are GitHub's (§5.3 Op outputs)
		Out:   fields(str("remote").is(KindRemote), str("headOid").is(KindOID), num("number").opt(), str("url").opt()),
		Bound: []string{"head OID", "body hash (op marker included)", "gh_node_id"}, Sig: SigAlways, Rollback: CovExternal, Rootd: true},
	taints(rd("gh.pr.read", "Read a pull request on one of your remotes. The output taints this task.", host, "", str("remote"), num("number")),
		obj("pr").hash()),
	admin("go.private.set", SigNone, str("agent"), str("patterns")),
	// no memory op is Reversible, so none waits for a phone: agentboxd quarantines a write that Cedar asks about and refuses
	// such a forget (§8)
	agentboxd(Op{Name: "memory.forget", Desc: "Forget a fact you could read now. A forget is refused where policy would ask.", Class: Agentboxd,
		Group: GSideEffect, Resource: mscope, ResourceFrom: "factId", Args: fields(str("factId").is(KindFact)), Bound: []string{"fact ID"},
		Sig: SigTainted, Rollback: CovLogical, WorkspaceBindable: true}),
	admin("memory.purge", SigAlways, str("factId").is(KindFact)).signed(CovNone, "bodyHash", "scope", "state"),
	agentboxd(rd("memory.read", "Read facts from a memory scope. A query finds whole words only. Tainted facts taint this task first, so a clean task "+
		"skips them unless it passes raise: true.", mscope, "scope", str("scope").is(KindScope), str("query").opt().hash(),
		flag("raise").opt().is(KindBool))).out(list("facts").hash().is(KindFacts), flag("more").opt().is(KindBool), flag("queryCut").opt().is(KindBool)),
	admin("memory.review", SigRelease, str("factId").is(KindFact), str("decision").is(KindDecision), str("bodyHash").is(KindDigest)).
		signed(CovNone, "scope", "author", "tainted", "wsBound", "title", "body"),
	agentboxd(Op{Name: "memory.write", Desc: "Write a fact to a memory scope. It expires after 180 days unless ttlDays gives another time.",
		Class: Agentboxd, Group: GSideEffect, Resource: mscope, ResourceFrom: "scope", Args: fields(str("scope").is(KindScope),
			str("title").hash().is(KindTitle), str("body").hash(), num("ttlDays").opt().is(KindTTLDays)),
		Out:   fields(str("id").is(KindFact), str("state").is(KindFactState), flag("bound").is(KindBool)),
		Bound: []string{"body hash"}, Sig: SigTainted, Rollback: CovLogical, WorkspaceBindable: true}),
	{Name: "net.allow_domain", Desc: "Ask a human to add host:port to your egress list.", Class: Live, Group: GSideEffect, Resource: []string{"Domain"},
		ResourceFrom: "host", Args: fields(str("host"), num("port"), str("reason")),
		Out:   fields(flag("alreadyAllowed").opt().is(KindBool)), // host:port is already on the caller's lists: no P (§5.3)
		Bound: []string{"host:port", "agent", "the workspace credential count"}, Sig: SigAlways, Rollback: CovNone, Rootd: true},
	admin("onfailure.set", SigNone, str("agent").opt().is(KindAgent), str("cli").opt()), // no agent: off (#755)
	admin("op.resolve", SigNone, str("id"), str("outcome")),
	rd("os.generations", "List the OS generations.", host, "").out(list("generations").is(KindGenerations)),
	{Name: "os.pkg.install", Desc: "Install Ubuntu packages into a new OS generation.", Class: OS, Group: GSideEffect, Resource: []string{"Package"},
		ResourceFrom: "packages", Args: fields(list("packages").is(KindPkgspecs)), Out: genOut,
		Bound: []string{"closure + .deb hashes", "base gen", "dpkg-status hash", "end state"}, Sig: SigAlways, Rollback: CovOS, Rootd: true},
	{Name: "os.pkg.remove", Desc: "Remove Ubuntu packages in a new OS generation.", Class: OS, Group: GSideEffect, Resource: []string{"Package"},
		ResourceFrom: "packages", Args: fields(list("packages").is(KindPackages)), Out: genOut,
		Bound: []string{"closure + .deb hashes", "base gen", "dpkg-status hash", "end state"}, Sig: SigAlways, Rollback: CovOS, Rootd: true},
	// os.plan: a human's os op on rootd-admin.sock, as a human-started P, or from uid 0 with now at once (#740)
	admin("os.plan", SigNone, str("target"), obj("args"), flag("now").opt(), flag("noReboot").opt(), flag("reinstall").opt()),
	{Name: "os.rollback", Desc: "Roll the OS back to a kept generation.", Class: OS, Group: GSideEffect, Resource: []string{"Generation"},
		ResourceFrom: "gen", Args: fields(num("gen").is(KindNumber)), Out: genOut, Bound: []string{"gen ID", "kernel", "boot entry", "base gen"},
		Sig: SigAlways, Rollback: CovOS, Rootd: true},
	{Name: "os.unit.disable", Desc: "Disable a systemd unit in a new OS generation.", Class: OS, Group: GSideEffect, Resource: []string{"Unit"},
		ResourceFrom: "unit", Args: fields(str("unit").is(KindUnit)), Out: genOut, Bound: []string{"unit name", "base gen", "dpkg-status hash"},
		Sig: SigAlways, Rollback: CovOS, Rootd: true},
	{Name: "os.unit.enable", Desc: "Enable a systemd unit in a new OS generation.", Class: OS, Group: GSideEffect, Resource: []string{"Unit"},
		ResourceFrom: "unit", Args: fields(str("unit").is(KindUnit)), Out: genOut, Bound: []string{"unit name", "base gen", "dpkg-status hash"},
		Sig: SigAlways, Rollback: CovOS, Rootd: true},
	{Name: "os.update", Class: OS, Group: GSideEffect, Human: true, Resource: host, Out: genOut,
		Bound: []string{"closure + .deb hashes", "base", "updatePolicyDigest"}, Sig: SigDelta, Rollback: CovOS, Rootd: true},
	admin("passkey.confirm", SigAlways, str("regId")).signed(CovNA, "regId", "credIdHash", "coseKeyHash", "createdAt", "aaguid").
		out(str("credIdHash")), // §5.4
	admin("passkey.register", SigNone, str("name")).out(str("regId"), str("url"), num("expiresAt")), // the registration window (§5.4)
	admin("passkey.revoke", SigNone, str("id")).out(num("denied")),                                  // the approved rows it signed, now denied
	admin("pending.deny", SigNone, str("id"), list("strike").opt(), flag("all").opt()),
	admin("phone.setup", SigNone, flag("rotateToken").opt()).out(str("box"), str("token").drop()), // the ntfy token: in the reply only
	rd("pkg.search", "Search the Ubuntu archive for packages.", host, "", str("query").is(KindQuery)).out(list("packages").is(KindPkgRows)),
	admin("policy.set", SigNone, str("policy").hash()).out(str("policyDigest")), // the loaded set's (§5.2)
	admin("procedural.set", SigNone, str("body").hash()),
	admin("push.policy.set", SigAllow, str("remote"), str("policy")).signed(CovNA, "remote ID", "owner", "remote_url", "gh_node_id", "visibility", "policy"),
	func() Op {
		// the remotes row (App. E): agent is its owner, project the local bare repo pushes run from (§5.3)
		o := admin("remote.set", SigNone, str("id"), str("agent"), str("project"), str("url"))
		o.Out = fields(str("nodeId"), str("visibility")) // read from GitHub REST at set time
		return o
	}(),
	{Name: "repo.create", Desc: "Create a local git repo.", Class: Safe, Group: GSafe, Resource: []string{"Host", "Repo"},
		Args: fields(str("name")), Sig: SigNone, Rollback: CovNone, Rootd: true},
	// agentbox repo export (#1127): oid is the commit of the branch that the person gets as a git bundle. Nothing on the box changes
	admin("repo.export", SigNone, str("agent").is(KindAgent), str("repo"), str("branch"), str("oid").is(KindOID)),
	// agentbox repo import (#974): oid is the commit of the branch that a person sent as a git bundle, and becomes main's. dstOid is main's
	// before it, commits is how many main gets, and files how many oid has. Only rootd's own stream call of that name asks for it
	admin("repo.import", SigAlways, str("agent").is(KindAgent), str("repo"), str("oid").is(KindOID)).
		signed(CovRevert, "project", "branch", "oid", "dstOid", "commits", "files").out(str("oid").is(KindOID)),
	{Name: "repo.merge", Desc: "Merge a branch into a local repo's main.", Class: Live, Group: GSideEffect, Resource: repo, ResourceFrom: "p",
		Args: fields(str("p"), str("srcOid"), str("dstOid")), Out: fields(str("oid").is(KindOID), flag("tainted")), // tainted: RESULT's (X-G1)
		Bound: []string{"source and target OIDs", "taintsMain"}, Sig: SigAlways, Rollback: CovRevert, Rootd: true},
	{Name: "repo.push", Desc: "Push an agent/<you>/* ref to one of your registered remotes.", Class: Live, Group: GSideEffect, Resource: repo, ResourceFrom: "remote",
		Args: fields(str("remote"), str("ref"), str("oid")), Out: fields(str("remote").is(KindRemote), str("oid").is(KindOID)),
		Bound: []string{"OID", "remote_url", "gh_node_id"}, Sig: SigPolicy, Rollback: CovNone, Rootd: true},
	admin("secret.set", SigNone, str("name"), str("value").drop()),
	admin("snapshot.remove", SigNone, str("id").is(KindSnapshot)),
	rd("system.info", "Show box and release information.", host, "").out(str("release").is(KindRelease), str("arch").is(KindArch),
		list("appBases").is(KindBases)),
	admin("taint.clear", SigAlways, str("subject").is(KindSubject), str("contentId").is(KindContentID)).signed(CovNone, "epoch", "base", "treeDigest",
		"controlPaths", "controlDigest", "added", "changed", "deleted", "notShown", "gitMoves", "commits", "report", "highRisk", "mismatch", "diff"),
	// delta makes a human-started P an approver signs; off runs at once (#744)
	admin("update.policy.set", SigDeltaOn, str("policy")).signed(CovNA, "policy", "reboot", "rules"),
	{Name: "workbench.add_package", Desc: "Add Ubuntu packages to your workbench image.", Class: OS, Group: GSideEffect, Resource: []string{"Package"},
		ResourceFrom: "packages", Args: fields(list("packages").is(KindPackages)), Out: fields(str("image").is(KindDigest)),
		Bound: []string{"closure + .deb hashes", "base image digest"}, Sig: SigAlways, Rollback: CovOS, Rootd: true},
	admin("workbench.plan", SigNone, str("agent").is(KindAgent), list("packages").is(KindPackages)), // a human-started P (#758)
	admin("workbench.rollback", SigNone, str("agent").is(KindAgent), flag("taskImage").opt()),       // the previous image back (#758)
	// agentbox workspace get and put (#1138): what a person takes from an agent's workspace, and what they put into it. names are the first
	// of what came, and sha256 is that of the lines which sha256sum prints for the files, in the order of their paths
	admin("workspace.get", SigNone, str("agent").is(KindAgent), str("path"), num("files"), num("bytes")),
	admin("workspace.put", SigNone, str("agent").is(KindAgent), list("names"), num("files"), num("bytes"), str("sha256").is(KindDigest), flag("replace")),
	{Name: "workspace.restore", Desc: "Restore your workspace from one of its snapshots. A tainted snapshot needs the laptop CLI.", Class: Live, Group: GSideEffect, Resource: []string{"WorkspaceSnap"},
		ResourceFrom: "id", Args: fields(str("id")), Bound: []string{"snapshot ID", "snapshot taint", "tree digest", "diff digest vs current"},
		Sig: SigAlways, Rollback: CovWS, Reversible: true, Rootd: true},
	{Name: "workspace.snapshot", Desc: "Take a read-only snapshot of your workspace.", Class: Safe, Group: GSafe, Resource: []string{"Host", "Repo"},
		Out: fields(str("id").is(KindSnapshot)), Sig: SigNone, Rollback: CovNone, Rootd: true},
})))

// DeputyHosts are the registry constant deputyHosts (§5.3, §6.2): they fetch from any origin a request names, so only
// a human adds one, per agent, never common.list, and the approval shows the DEPUTY HOST line.
var DeputyHosts = []string{"proxy.golang.org", "sum.golang.org"}

// cedarHead is the hand-kept part of the Cedar schema (Appendix D): the entity types. The context type comes from Ctx
// and the actions from Registry.
const cedarHead = `  entity Human; entity Agent { skills: Set<String> }; entity Host; entity Domain; entity Repo; entity Generation; entity WorkspaceSnap;
  entity Lease { holder?: Agent };
  entity App { owner: Agent, manifestChanged: Bool, exposureChanged: Bool };
  entity Path { path: String, app?: App };
  entity Package { name: String };
  entity Unit { name: String };
  entity MemoryScope { kind: String, owner?: Agent };
  entity Task { executor?: Agent, skill?: String, originatorAgent?: Agent, originatorHuman?: Human };
  entity Inbox { owner: Agent, peers: Set<Agent> };
`
