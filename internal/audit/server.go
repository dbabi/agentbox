package audit

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// Producer is one producer socket: /run/agentbox-audit/<Name>.sock, accepted only from peers with UID (§2.1).
type Producer struct {
	Name string
	UID  uint32
}

const rootdProducer = "rootd"

// Defaults from §9.
const (
	DefaultSegmentBytes = 64 << 20
	DefaultSegmentAgeMs = 24 * 3600 * 1000
	DefaultReserveBytes = 512 << 20
	reserveSlack        = 1 << 30 // disk-full mode ends once free space is above the reserve plus 1 GiB
	maxRecord           = 1 << 20
	slowMs              = 2000 // once the disk took this long for a record, the ACKs say so (#878)
)

// Server is agentbox-auditd: the only writer of the audit segments and taint.db.
type Server struct {
	Dir          string
	Seal         Sealer
	SegmentBytes int64
	SegmentAgeMs int64
	ReserveBytes int64
	Logf         func(format string, args ...any)
	Crash        func(point string)             // test hook for the crash-mid-seal gate
	AgentUID     func(name string) (int, error) // ag-<name>'s uid, for rekeyWorkspaces; nil looks up the user

	// clocks and the free-space probe; tests replace them
	Wall   func() int64
	Boot   func() int64
	BootID string
	Avail  func() (uint64, error)

	mu       sync.Mutex
	db       *sql.DB
	rdb      *sql.DB  // taint.db's read pool, for question
	f        *os.File // the open segment, O_APPEND
	seg      uint64
	seq      uint64
	last     string // line hash of record seq
	end      int64  // bytes of the open segment that hold complete records
	openBoot int64  // ts_boot of the open segment's open record
	lastWall int64
	lastBoot int64
	sealing  bool  // close is written; the segment still needs rootd's seal and its successor's open
	needOpen bool  // the open segment has no open record yet: nothing else may be appended first
	torn     bool  // a failed append may have left bytes past end
	unsynced error // read the chain again before the next record: a failed fdatasync may have lost bytes that the head names
	unacked  bool  // the same, as taint.db lacks the INTENT at its end (checkIntent)
	diskFull bool

	// seal work Start leaves for rootd, which starts after auditd (Settle): create, no segment yet, so seg 1 waits for
	// audit.create; reseal, the close hash of the segment before the newest, an empty one that a seal made just before
	// a crash: that seal is done again before the newest gets its open
	create bool
	reseal string

	created bool     // this process's audit.create succeeded, so seg 1 has its +a even with no record yet
	alerts  []string // alert reasons raised while the chain could take no record: ready writes them first

	repeats map[sent]*repeats // each TAINT and CONNECT with a record in the last minute or so (#892)
	slowest int64             // the longest that the disk took for a record, in ms (#878)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) crash(p string) {
	if s.Crash != nil {
		s.Crash(p)
	}
}

// Start opens taint.db and the chain: it marks a torn tail, and at its first start in a new boot it closes the open
// segment. It calls no rootd: the first segment, and the seal a new boot or a crash left, wait for Settle or the
// first record, since rootd starts after auditd. Nothing is ACKed before them.
func (s *Server) Start() error {
	if s.SegmentBytes == 0 {
		s.SegmentBytes = DefaultSegmentBytes
	}
	if s.SegmentAgeMs == 0 {
		s.SegmentAgeMs = DefaultSegmentAgeMs
	}
	if s.ReserveBytes == 0 {
		s.ReserveBytes = DefaultReserveBytes
	}
	if s.Wall == nil {
		s.Wall = func() int64 { return time.Now().UnixMilli() }
	}
	if s.Boot == nil {
		s.Boot = bootTimeMs
	}
	if s.BootID == "" {
		s.BootID = bootID()
	}
	if s.Avail == nil {
		s.Avail = func() (uint64, error) { return availBytes(s.Dir) }
	}
	if s.AgentUID == nil {
		s.AgentUID = func(name string) (int, error) {
			u, err := user.Lookup("ag-" + name)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(u.Uid)
		}
	}
	ns, err := Segments(s.Dir)
	if err != nil {
		return err
	}
	db, err := openTaintDB(filepath.Join(s.Dir, "taint.db"), len(ns) > 0)
	if err != nil {
		return err
	}
	if err := rekeyWorkspaces(db, s.AgentUID); err != nil {
		db.Close()
		return fmt.Errorf("taint.db: rekey workspace subjects: %v", err)
	}
	rdb, err := openTaintReader(filepath.Join(s.Dir, "taint.db"))
	if err != nil {
		db.Close()
		return err
	}
	s.db, s.rdb, s.repeats = db, rdb, map[sent]*repeats{}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkSpace()
	return s.openChain()
}

// Settle does what Start left for rootd (ready): the daemon calls it after READY=1. Until it succeeds nothing is
// ACKed, and each record tries again.
func (s *Server) Settle() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready()
}

func (s *Server) openChain() error {
	ns, err := Segments(s.Dir)
	if err != nil {
		return err
	}
	if len(ns) == 0 {
		s.create = true // ready asks rootd for seg 1
		return nil
	}
	n := ns[len(ns)-1]
	path := filepath.Join(s.Dir, SegName(n))
	if err := dropCache(path); err != nil { // read what is on the disk: after a failed fdatasync, the cache may differ
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sc, err := ScanSegment(data, "", 0, false)
	if err != nil {
		return fmt.Errorf("%s: %w", SegName(n), err)
	}
	if n == 1 && sc.Records == 0 && !s.created {
		s.create = true // rootd's audit.create may have stopped before +a: ready asks again (it is idempotent) first
		return nil
	}
	var p *Scan
	if n > 1 { // as verify reads it: the newest follows the close before it, or auditd would extend a chain verify rejects
		pdata, err := os.ReadFile(filepath.Join(s.Dir, SegName(n-1)))
		if err == nil {
			p, err = follows(pdata, data, sc)
		}
		if err != nil {
			return fmt.Errorf("%s, the newest segment: %w", SegName(n), err)
		}
	}
	s.seg, s.seq, s.last, s.end = n, 0, ZeroHash, sc.End
	if sc.Records > 0 {
		s.seq, s.last = sc.Last.Seq, sc.LastHash
	} else if n > 1 {
		// the seal created this segment, and a crash came before (or during) its open: chain to the close before it
		s.reseal = p.LastHash // the seal is idempotent: it may have stopped before +i; ready asks rootd for it again
		s.seq, s.last = p.Last.Seq, p.LastHash
		if p.Last.BootID == s.BootID { // so writeOpen logs a clock step since that close
			s.lastWall, s.lastBoot = p.Last.TsWall, p.Last.TsBoot
		}
	}
	// a closed segment may already be +i, which refuses any open for write; finishSeal opens its successor
	if !sc.Closed {
		if s.f, err = openFile(path, os.O_WRONLY|os.O_APPEND, 0); err != nil {
			return err
		}
	}
	if sc.OpenRec == nil && !sc.Closed {
		s.needOpen = true // set before markTorn: no clock_step may come ahead of the segment's open
	}
	if sc.Undeclared() > 0 && !sc.Closed {
		if err := s.markTorn(data[sc.End:]); err != nil {
			return err
		}
	}
	if sc.OpenRec != nil {
		s.openBoot = sc.OpenRec.TsBoot
		if sc.Last.BootID == s.BootID {
			s.lastWall, s.lastBoot = sc.Last.TsWall, sc.Last.TsBoot
		}
	}
	if sc.Intent != nil && !sc.Closed {
		if err := s.checkIntent(sc.Intent); err != nil {
			return err
		}
	}
	switch {
	case sc.Closed:
		s.sealing = true // ready asks rootd for the seal
	case s.reseal != "": // the open waits for the seal again (ready)
	case sc.OpenRec == nil:
		s.needOpen = true
		return s.writeOpen()
	case sc.OpenRec.BootID != s.BootID:
		err = s.closeSegment() // first start in a new boot; ready asks rootd for the seal
	}
	if err != nil && s.sealing {
		s.logf("audit: %v; nothing is ACKed until the seal succeeds", err) // retried at every request
		err = nil
	}
	return err
}

// markTorn declares the bytes past the last complete record: "#\n" first if they lack a "\n", then torn{offset, len,
// sha256}, chained to the last complete record. Nothing is truncated, so +a never has to come off (§9). The "#" keeps
// a record cut just before its "\n" from becoming valid JSON, and so a live record; it is printable, so segments stay
// text for grep and the like.
func (s *Server) markTorn(tail []byte) error {
	off := s.end
	if len(tail) > 0 && tail[len(tail)-1] != '\n' {
		end := []byte("#\n")
		if _, err := writeFile(s.f, end); err != nil {
			return err
		}
		tail = append(tail[:len(tail):len(tail)], end...)
	}
	s.end = off + int64(len(tail)) // append counts the torn record from here
	s.logf("audit: %s: torn tail of %d bytes at offset %d", SegName(s.seg), len(tail), off)
	b, _ := json.Marshal(tornBody{off, int64(len(tail)), lineHash(tail)})
	d := s.clockStep()
	if _, err := s.append(TypeTorn, "auditd", uint32(os.Getuid()), 0, b); err != nil {
		// undeclared again: the retry's tail runs from off, the "\n" and any partial torn bytes included
		s.end, s.torn = off, true
		return err
	}
	if s.needOpen {
		return nil // writeOpen logs the step since the last close
	}
	return s.logClockStep(d) // only now: the first chained record after the torn bytes must be the torn record
}

// dropCommit empties taint.db-wal after a commit that failed. If only its fsync did, the file has the whole transaction. This process
// doesn't look at that any more, but the next one would take it for a commit, and its row for that of a confirmed INTENT (#1048).
func (s *Server) dropCommit() {
	var busy, frames, done int
	err := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &done)
	if err == nil && busy != 0 {
		err = errors.New("a reader has it")
	}
	if err != nil {
		s.logf("audit: taint.db-wal can still have a commit that failed: %v", err)
	}
}

// checkIntent appends unconfirmed{seq} if taint.db lacks in, the chain's last INTENT: the sync, the insert or the commit after
// its write failed, or auditd ended before them (#1048). So nobody had its ACK, and no RESULT comes for it. rdb, as the caller
// can hold db's one connection.
func (s *Server) checkIntent(in *Record) error {
	var b struct {
		OpID string `json:"opId"`
	}
	json.Unmarshal(in.Body, &b)
	var n int
	if err := s.rdb.QueryRow("SELECT count(*) FROM ops WHERE op_id=? AND intent_seq=?", b.OpID, in.Seq).Scan(&n); err != nil || n > 0 {
		return err
	}
	s.logf("audit: INTENT %s (record %d) was never confirmed", b.OpID, in.Seq)
	body, _ := json.Marshal(unconfirmedBody{in.Seq})
	_, err := s.append(TypeUnconfirmed, "auditd", uint32(os.Getuid()), 0, body)
	return err
}

// repairTail runs after a failed append: whatever reached the file past end is declared torn before the next record.
func (s *Server) repairTail() error {
	p := filepath.Join(s.Dir, SegName(s.seg))
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	s.torn = false
	if int64(len(data)) > s.end {
		if err := s.markTorn(data[s.end:]); err != nil {
			s.torn = true
			return err
		}
	}
	return nil
}

// writeOpen logs a clock step since the previous segment's last record after open: a segment must start with open.
func (s *Server) writeOpen() error {
	d := s.clockStep()
	if _, err := s.append(TypeOpen, "auditd", uint32(os.Getuid()), 0, nil); err != nil {
		return err
	}
	s.needOpen = false
	s.openBoot = s.lastBoot
	return s.logClockStep(d)
}

// rotate: stop ACKing (the caller holds mu), append close, fdatasync, close the fd, ask rootd to seal, open the next
// segment with open{prev = hash(close)} (§9).
func (s *Server) rotate() error {
	if err := s.closeSegment(); err != nil {
		return err
	}
	return s.finishSeal()
}

// closeSegment is rotate up to the seal: once close is written, nothing else may follow it.
func (s *Server) closeSegment() error {
	if err := s.noteClockStep(); err != nil { // before close's body: close must name the record right before it
		return err
	}
	b, _ := json.Marshal(closeBody{s.seq, s.last})
	seq := s.seq
	_, err := s.append(TypeClose, "auditd", uint32(os.Getuid()), 0, b)
	if s.seq != seq {
		s.sealing = true // close is in the file even if fdatasync failed: nothing may follow it; finishSeal syncs again
	}
	if err != nil {
		return err
	}
	s.crash("close-written")
	return nil
}

func (s *Server) finishSeal() error {
	if s.f != nil {
		if err := syncFile(s.f); err != nil {
			s.unsynced = err
			return err
		}
		s.f.Close()
		s.f = nil
	}
	if err := s.Seal.Seal(s.seg, s.last); err != nil {
		return fmt.Errorf("audit.seal %s: %w", SegName(s.seg), err)
	}
	s.crash("sealed")
	f, err := openFile(filepath.Join(s.Dir, SegName(s.seg+1)), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	s.f, s.seg, s.end, s.sealing, s.needOpen = f, s.seg+1, 0, false, true
	return s.writeOpen()
}

// reopen rebuilds the head from what is on disk after a failed fdatasync. Linux reports a writeback error once and
// marks the pages clean, so a later fdatasync succeeds without writing them: only a read from the disk shows whether
// the record is there. openChain declares bytes that are not there torn and goes on from the last record that is.
func (s *Server) reopen() error {
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
	s.torn, s.sealing, s.needOpen, s.unsynced, s.unacked, s.reseal = false, false, false, nil, false, ""
	s.lastWall, s.lastBoot = 0, 0 // as at start: openChain takes them from the last record on disk, after any torn
	err := s.openChain()
	if err == nil {
		err = s.unsynced // openChain holds back a new boot's failed seal: its close may have failed fdatasync again
	}
	if err != nil {
		s.unsynced = err // the head is not known yet: read it again before the next record
	}
	return err
}

// ready brings the chain to a state that can take a record: the first segment created, the head reread after a failed
// fdatasync or an INTENT without an ACK, a pending seal done, a torn tail declared, a full segment rotated.
func (s *Server) ready() error {
	if s.create {
		if err := s.Seal.Create(1); err != nil {
			return err
		}
		s.create, s.created = false, true
		if err := s.openChain(); err != nil {
			s.unsynced = err // reopen reads the chain again before the next record
			return err
		}
	}
	if s.unsynced != nil || s.unacked {
		if err := s.reopen(); err != nil {
			return err
		}
	}
	if s.reseal != "" {
		if err := s.Seal.Seal(s.seg-1, s.reseal); err != nil {
			return fmt.Errorf("audit.seal %s: %w", SegName(s.seg-1), err)
		}
		s.reseal = ""
	}
	if s.sealing {
		if err := s.finishSeal(); err != nil {
			return err
		}
	}
	if s.torn {
		if err := s.repairTail(); err != nil {
			return err
		}
	}
	if s.needOpen {
		if err := s.writeOpen(); err != nil {
			return err
		}
	}
	if s.end >= s.SegmentBytes || s.Boot()-s.openBoot >= s.SegmentAgeMs {
		if err := s.rotate(); err != nil {
			return err
		}
	}
	return s.writeAlerts()
}

// append writes one record with a single write on the O_APPEND fd, then fdatasync. A wall-clock step against
// CLOCK_BOOTTIME since the previous record is logged first; it never rotates anything.
func (s *Server) append(typ, producer string, uid uint32, pid int32, body json.RawMessage) (uint64, error) {
	// rotate logs it before close, writeOpen after open, markTorn after torn; before open, everything waits for open
	if typ != TypeClockStep && typ != TypeClose && typ != TypeOpen && typ != TypeTorn && !s.needOpen {
		if err := s.noteClockStep(); err != nil {
			return 0, err
		}
	}
	wall, boot := s.Wall(), s.Boot()
	r := Record{Seq: s.seq + 1, Prev: s.last, TsWall: wall, TsBoot: boot, BootID: s.BootID, Type: typ, Producer: producer, UID: uid, PID: pid, Body: body}
	line, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	n, err := writeFile(s.f, append(line, '\n'))
	if err != nil {
		if n > 0 {
			s.torn = true
		}
		return 0, err
	}
	s.seq, s.last, s.end = r.Seq, lineHash(line), s.end+int64(n)
	if typ != TypeTorn || !s.needOpen { // a torn record before open leaves the step since the last close for writeOpen to log
		s.lastWall, s.lastBoot = wall, boot
	}
	if err := syncFile(s.f); err != nil {
		s.unsynced = err // not ACKed, and ready rereads the head from the disk before the next record
		return r.Seq, err
	}
	return r.Seq, nil
}

// The segment fd's open, write and sync; tests replace them to inject faults.
var (
	openFile  = os.OpenFile
	writeFile = (*os.File).Write
	syncFile  = fdatasync
)

// noteClockStep appends clock_step{delta} when the wall clock moved more than 1 s apart from CLOCK_BOOTTIME since the
// previous record.
func (s *Server) noteClockStep() error { return s.logClockStep(s.clockStep()) }

func (s *Server) clockStep() int64 {
	if s.lastBoot == 0 {
		return 0
	}
	return (s.Wall() - s.lastWall) - (s.Boot() - s.lastBoot)
}

func (s *Server) logClockStep(d int64) error {
	if d > 1000 || d < -1000 {
		b, _ := json.Marshal(clockStepBody{d})
		_, err := s.append(TypeClockStep, "auditd", uint32(os.Getuid()), 0, b)
		return err
	}
	return nil
}

func (s *Server) reservePath() string { return filepath.Join(s.Dir, ".reserve") }

// checkSpace enters disk-full mode below the reserve (deleting it frees the room admin ops need) and leaves it once
// there is room for the reserve plus 1 GiB.
func (s *Server) checkSpace() {
	avail, err := s.Avail()
	if err != nil {
		return
	}
	switch {
	case !s.diskFull && avail < uint64(s.ReserveBytes):
		s.enterDiskFull("free space below the reserve")
	case s.diskFull && avail > uint64(s.ReserveBytes+reserveSlack):
		if err := s.makeReserve(); err != nil {
			return
		}
		s.diskFull = false
		s.logf("audit: CRITICAL: disk-full mode ended; reserve recreated")
		s.alert("disk_ok")
	case !s.diskFull:
		if fi, err := os.Stat(s.reservePath()); err != nil || fi.Size() < s.ReserveBytes {
			if err := s.makeReserve(); err != nil {
				s.enterDiskFull("cannot keep the reserve: " + err.Error())
			}
		}
	}
}

func (s *Server) makeReserve() error {
	f, err := os.OpenFile(s.reservePath(), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	err = fallocate(f, s.ReserveBytes)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(s.reservePath())
	}
	return err
}

func (s *Server) enterDiskFull(why string) {
	if s.diskFull {
		return
	}
	os.Remove(s.reservePath())
	s.diskFull = true
	s.logf("audit: CRITICAL: disk-full mode (%s): only admin ops from rootd are ACKed", why)
	s.alert("disk_full")
}

// alert writes a critical alert record. While the chain can take no record (at start, or while a seal waits for
// rootd), the alert waits, and ready writes it before the next record; the journal line above is the fallback.
func (s *Server) alert(reason string) {
	s.alerts = append(s.alerts, reason)
	if ((s.unsynced != nil || s.unacked) && s.reopen() != nil) || s.f == nil || s.sealing || s.reseal != "" || (s.torn && s.repairTail() != nil) || (s.needOpen && s.writeOpen() != nil) {
		return
	}
	if err := s.writeAlerts(); err != nil {
		s.logf("audit: alert %s not recorded yet: %v", reason, err)
	}
}

// writeAlerts appends the alerts that wait, oldest first. One whose append fails waits again, even if its bytes reached
// the disk before a failed fdatasync: a second copy of an alert beats a lost one.
func (s *Server) writeAlerts() error {
	for len(s.alerts) > 0 {
		b, _ := json.Marshal(map[string]string{"reason": s.alerts[0]})
		if _, err := s.append(TypeAlert, "auditd", uint32(os.Getuid()), 0, b); err != nil {
			return err
		}
		s.alerts = s.alerts[1:]
	}
	return nil
}

// Reply is auditd's answer to one request line. An INTENT is ACKed only with OK. An ACK with no Seq wrote no record: a
// question, the TAINT of a ref (#770) or a READ_INTENT (#843) that changes nothing, or a TAINT or CONNECT that repeats one
// of the last minute (#892).
type Reply struct {
	OK      bool             `json:"ok"`
	Seq     uint64           `json:"seq,omitempty"`
	Code    string           `json:"code,omitempty"`
	Detail  string           `json:"detail,omitempty"`
	Moved   map[string]int64 `json:"moved,omitempty"` // STALE: the current epoch of each subject that moved
	Applied *bool            `json:"applied,omitempty"`
	View    *taintView       `json:"view,omitempty"`
	Subject *SubjectView     `json:"subject,omitempty"` // taint.subject
	Op      *opView          `json:"op,omitempty"`
	Head    *approval.Head   `json:"head,omitempty"`    // audit.head
	Tainted bool             `json:"tainted,omitempty"` // READ_INTENT: the source is tainted, and so is its reader now
	SlowMs  int64            `json:"slowMs,omitempty"`  // an ACK: the longest that the disk took for a record so far, from slowMs on (#878)
}

// NACK codes.
const (
	CodeStale       = "STALE"       // an epoch in taintEpochs moved (STALE{taint_moved}, §5.2)
	CodeDiskFull    = "DISK_FULL"   // disk-full mode: only admin ops from rootd
	CodeViolation   = "VIOLATION"   // a taint write rule or an op's producer rule was broken; logged
	CodeNotAllowed  = "NOT_ALLOWED" // this producer may not send this
	CodeBadRecord   = "BAD_RECORD"
	CodeUnknownOp   = "UNKNOWN_OP"
	CodeDuplicate   = "DUPLICATE_OP"
	CodeUnavailable = "AUDIT_UNAVAILABLE"
)

type request struct {
	Type        string           `json:"type"`
	OpID        string           `json:"opId"`
	Name        string           `json:"name"`
	Origin      string           `json:"origin"` // "admin": rootd received the op on rootd-admin.sock
	Signer      string           `json:"signer"`
	H           string           `json:"h"`     // a pending op's H (signedKeys)
	Bound       json.RawMessage  `json:"bound"` // the op's bound inputs (signedKeys)
	Sig         json.RawMessage  `json:"sig"`   // the approval's signature over H (signedKeys)
	Status      string           `json:"status"`
	TaintEpochs map[string]int64 `json:"taintEpochs"`
	Args        struct {
		Subject   string `json:"subject"`
		ContentID string `json:"contentId"`
		ID        string `json:"id"` // workspace.restore: the snapshot id
	} `json:"args"`
	Agent     string          `json:"agent"`
	Outputs   json.RawMessage `json:"outputs"`
	Subject   string          `json:"subject"`
	Source    string          `json:"source"`
	Reader    string          `json:"reader"`
	Holder    string          `json:"holder"`
	Workspace string          `json:"workspace"`
	Task      string          `json:"task"`
	ErrorCode string          `json:"errorCode"`
	// keys' local LLM record (#287): whether keys serves the request as tainted, which the ledger may not contradict
	RequestTainted *bool `json:"requestTainted"`
}

// opView is op.get's answer: the op's INTENT, its origin and signer as the INTENT has them (#143), and its RESULT's
// status once there is one.
type opView struct {
	OpID      string `json:"opId"`
	Name      string `json:"name"`
	Origin    string `json:"origin,omitempty"`
	Signer    string `json:"signer,omitempty"`
	IntentSeq int64  `json:"intentSeq"`
	ResultSeq *int64 `json:"resultSeq,omitempty"`
	Status    string `json:"status,omitempty"`
}

// Who may send what (§9). Every producer may raise taint; only rootd registers writers and subjects and reads op state;
// each op's INTENT comes from the one producer that logs it (sender); and a DENY or DENY_FLOOD by floor comes from
// rootd alone (Handle, #355).
var (
	// bestEffort are the types that are only logged, each with the producers that send it (nil: all five). LLM is
	// keys' record of each model request (§6.3: INTENT is ACKed before forwarding): it has no registry op, so it is
	// logged like the other records here, and keys forwards only after the ACK
	bestEffort = map[string][]string{"DENY": nil, "DENY_FLOOD": nil, "WITNESS": {rootdProducer}, "GATE_MISMATCH": {rootdProducer},
		"PAD_OVERRUN": {rootdProducer, "agentboxd"}, "QUOTE": {rootdProducer}, "PAUSE_PID_STALE": {rootdProducer},
		"ALERT": {rootdProducer, "keys"}, "CACHE": {"proxy"}, "LLM": {"keys"}, "PASSKEY": {rootdProducer}, "CONNECT": {"proxy"},
		"BUS_STRIP": {"agentboxd"}, TypeImport: {rootdProducer}}
	rootdOnly = map[string]bool{"WRITER_ADD": true, "WRITER_DEL": true, "SUBJECT_ADD": true, "op.get": true, "audit.head": true}
	queryFrom = map[string]bool{rootdProducer: true, "agentboxd": true} // taint.get and taint.subject
	// reApproverSigner is an approver's signer as rootd records it (#24, #25): <name>:ssh or <name>:pk:<credIdHash>;
	// reSSHSigner is the first form alone, the only signer of a taint.clear (#951)
	reApproverSigner = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:(ssh|pk:[0-9a-f]{64})$`)
	reSSHSigner      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:ssh$`)
)

// sender is the one producer that may send r, or "" when any may. An INTENT, and a RESULT that names its op, come from
// the producer that logs the op: agentboxd for one it alone executes, rootd for every other (admin ops, ops that reach
// rootd, its own edits). The proxy, keys and git log no op. A RESULT also needs its INTENT's producer (apply).
func sender(r *request) string {
	switch {
	case rootdOnly[r.Type]:
		return rootdProducer
	case r.Type != "INTENT" && (r.Type != "RESULT" || r.Name == ""):
		return ""
	}
	if o, ok := ops.Lookup(r.Name); ok && !o.Rootd && o.Class != ops.Admin {
		return "agentboxd"
	}
	return rootdProducer
}

// Handle processes one request line from producer p (uid and pid from SO_PEERCRED) and returns the reply.
func (s *Server) Handle(p string, uid uint32, pid int32, line []byte) Reply {
	if rep, ok := s.question(p, line); ok {
		return rep
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw map[string]json.RawMessage
	var r request
	v, derr := ops.Decode(line) // no duplicate key at any depth: the checked copy is the stored one
	if derr != nil || json.Unmarshal(line, &raw) != nil || json.Unmarshal(raw["type"], &r.Type) != nil {
		return Reply{Code: CodeBadRecord, Detail: "not a JSON object with unique keys"}
	}
	isRootd := p == rootdProducer
	// Taint write rules (§9): a producer names a subject and a source, never tainted or an epoch, in any case (Go's
	// decoding ignores it). First, so no other refusal hides a violation.
	for k := range raw {
		if strings.EqualFold(k, "tainted") || strings.EqualFold(k, "epoch") {
			if isRootd {
				return Reply{Code: CodeBadRecord, Detail: "tainted and epoch are set by auditd; a clear is a taint.clear RESULT"}
			}
			return s.violation(p, uid, pid, line, "a tainted or epoch field")
		}
	}
	// A DENY's subject is an object (§9), not a taint subject; CheckDenyRecord checks its schema below.
	if r.Type != "DENY" && json.Unmarshal(line, &r) != nil {
		return Reply{Code: CodeBadRecord, Detail: "not a JSON object"}
	}
	if err := checkKeys(r.Type, raw); err != nil {
		return Reply{Code: CodeBadRecord, Detail: err.Error()}
	}
	if err := ops.CheckKeep(v, ""); err != nil { // §9: every record, whatever its type
		return Reply{Code: CodeBadRecord, Detail: err.Error()}
	}
	delete(raw, "type")
	if f := sender(&r); f != "" && f != p {
		what := r.Type
		if _, ok := ops.Lookup(r.Name); ok {
			what += " " + r.Name // only a name auditd knows: a made-up one may hold anything
		}
		return s.violation(p, uid, pid, line, what+" is "+f+"'s only")
	}
	// a pending op is rootd's: only rootd executes a P, so no other producer may log one (§5.2)
	if (r.Type == "INTENT" || r.Type == "RESULT") && strings.HasPrefix(r.OpID, ids.Pending+"_") && !isRootd {
		return s.violation(p, uid, pid, line, r.Type+" of a pending op is rootd's only")
	}
	if r.Origin != "" && !isRootd { // "admin" says rootd took the op on rootd-admin.sock
		return s.violation(p, uid, pid, line, "origin is rootd's only")
	}
	// only rootd checks an approval, so only its records have the key of who signed, whatever its value
	if _, ok := raw["signer"]; ok && !isRootd {
		return s.violation(p, uid, pid, line, "signer is rootd's only")
	}
	switch r.Type {
	case "taint.get", "taint.subject":
		if !queryFrom[p] {
			return Reply{Code: CodeNotAllowed}
		}
		if r.Type == "taint.subject" && len(raw) != 1 { // type is gone from raw
			return Reply{Code: CodeBadRecord, Detail: "taint.subject takes a subject and nothing else"}
		}
		return answer(s.db, &r)
	case "audit.head":
		// the newest complete record on disk, for P's auditHead: read from the head auditd keeps, so it writes nothing
		// and answers in disk-full mode too. After a failed fdatasync that head may name bytes that never reached the
		// disk, until the next record rereads it.
		seg := s.seg
		if s.end == 0 {
			seg-- // the open segment holds no record yet: the head is the close before it
		}
		// P holds integers only up to 2^53-1, so a head past them names nothing a P can bind
		if s.unsynced != nil || s.seq == 0 || s.seq > ops.MaxInt || seg > ops.MaxInt {
			return Reply{Code: CodeUnavailable, Detail: "no durable record to name yet"}
		}
		return Reply{OK: true, Head: &approval.Head{Segment: int64(seg), Seq: int64(s.seq), Hash: s.last}}
	case "op.get":
		var o opView
		var rs sql.NullInt64
		var st sql.NullString
		err := s.db.QueryRow("SELECT op_id, name, coalesce(origin, ''), coalesce(signer, ''), intent_seq, result_seq, status FROM ops WHERE op_id=?", r.OpID).
			Scan(&o.OpID, &o.Name, &o.Origin, &o.Signer, &o.IntentSeq, &rs, &st)
		if errors.Is(err, sql.ErrNoRows) {
			return Reply{OK: true}
		}
		if err != nil {
			return Reply{Code: CodeUnavailable, Detail: err.Error()}
		}
		if rs.Valid {
			o.ResultSeq, o.Status = &rs.Int64, st.String
		}
		return Reply{OK: true, Op: &o}
	case "INTENT", "RESULT", "TAINT", "READ_INTENT", "WRITER_ADD", "WRITER_DEL", "SUBJECT_ADD":
	default:
		from, ok := bestEffort[r.Type]
		if !ok {
			return Reply{Code: CodeBadRecord, Detail: fmt.Sprintf("unknown record type %q", r.Type)}
		}
		if from != nil && !slices.Contains(from, p) {
			why := r.Type + " comes only from " + strings.Join(from, " and ")
			s.logf("audit: %s.sock refused: %s", p, why)
			return Reply{Code: CodeNotAllowed, Detail: why}
		}
	}
	body, _ := json.Marshal(raw)
	// The DENY schema from the codes table (§9): an unknown code, a free-text field or an unhashed hash field is NACKed.
	if err := ops.CheckDenyRecord(r.Type, body); err != nil {
		return Reply{Code: CodeBadRecord, Detail: err.Error()}
	}
	// floor codes come only from rootd (§5.6 Integrity), and so do their records (#355): a DENY or DENY_FLOOD by floor
	// from another producer would put a denial rootd never issued in the log. CheckDenyRecord took exactly "by".
	if by := ""; (r.Type == "DENY" || r.Type == "DENY_FLOOD") && !isRootd && json.Unmarshal(raw["by"], &by) == nil && by == "floor" {
		why := r.Type + " by floor comes only from rootd"
		s.logf("audit: %s.sock refused: %s", p, why)
		return Reply{Code: CodeNotAllowed, Detail: why}
	}
	if code, why := checkRecord(p, r.Type, raw); code != "" {
		s.logf("audit: %s.sock refused: %s", p, why)
		return Reply{Code: code, Detail: why}
	}
	if r.Type == "QUOTE" {
		if err := checkQuote(raw["items"]); err != nil {
			s.logf("audit: %s from %s NACKed: %v", r.Type, p, err) // the pointer only, never the value
			return Reply{Code: CodeBadRecord, Detail: err.Error()}
		}
	}
	if r.Type == "INTENT" {
		if err := sinkCheck(r.Name, raw["args"], "/args", false); err != nil {
			s.logf("audit: %s from %s NACKed: %v", r.Type, p, err) // the pointer only, never the value
			return Reply{Code: CodeBadRecord, Detail: err.Error()}
		}
	}
	if r.Type == "INTENT" || r.Type == "RESULT" {
		if err := signedKeys(&r, v); err != nil {
			return Reply{Code: CodeBadRecord, Detail: err.Error()}
		}
	}
	s.checkSpace()
	if s.diskFull && !s.admitDiskFull(isRootd, &r) {
		return Reply{Code: CodeDiskFull}
	}
	if err := s.ready(); err != nil {
		s.failed(err)
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	defer tx.Rollback()
	now := s.Wall()
	before, err := changes(tx)
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	rep, after, err := s.apply(tx, p, &r, now)
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	if rep.Code != "" || rep.OK {
		return rep
	}
	n, err := changes(tx)
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	if n == before && (r.Type == "READ_INTENT" || r.Type == "TAINT" && strings.HasPrefix(r.Subject, "ref:")) {
		// no taint moves, and the chain has this reader's record for this source, whose taint has not moved since, or the
		// record that tainted this ref: another would only let a task that lists a repo (#843) or pushes (#770) in a loop
		// grow the log
		return Reply{OK: true, Tainted: rep.Tainted}
	}
	k, count := sent{r.Type, p, uid, pid, string(body)}, int64(1)
	w := s.repeats[k]
	if w != nil {
		if n == before && s.Boot()-w.at < repeatMs {
			w.n++
			return Reply{OK: true}
		}
		count += w.n
	}
	start := s.Boot()
	seq, err := s.append(r.Type, p, uid, pid, counted(body, count))
	if err != nil {
		s.failed(err)
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	// a branch's TAINT gets no record twice as it is (#770), so a push of many branches takes no room here
	if w != nil || (r.Type == "CONNECT" || r.Type == "TAINT" && !strings.HasPrefix(r.Subject, "ref:")) &&
		len(s.repeats) < maxRepeats && len(body) <= maxRepeatLen {
		s.repeats[k] = &repeats{at: s.Boot()}
	}
	if after != nil {
		err = after(int64(seq))
	}
	if err == nil {
		err = tx.Commit() // synchronous=FULL: durable when Commit returns
	}
	if err != nil {
		tx.Rollback()
		s.dropCommit()
		s.unacked = r.Type == "INTENT"
		s.failed(err)
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	// the slowest record so far, not this one: rootd so learns of a slow one of another producer's, and of one whose ACK it
	// did not wait for
	if s.slowest = max(s.slowest, s.Boot()-start); s.slowest >= slowMs {
		rep.SlowMs = s.slowest
	}
	rep.OK, rep.Seq = true, seq
	return rep
}

// question answers a plain taint.get, {"type":"taint.get","holder":H}, or taint.subject, {"type":"taint.subject","subject":S},
// with no other key, from a producer that may ask (§9 Access), out of taint.db's read pool, without the lock that a record
// holds through its fdatasync and commit: Cedar's context for each task request (agentboxd) waits on no other producer's
// record (#26, C-G7). The reply is the one Handle's locked path gives that line, from the committed rows. Any other line is
// false, and the locked path decides it.
func (s *Server) question(p string, line []byte) (Reply, bool) {
	if s.rdb == nil || !queryFrom[p] {
		return Reply{}, false
	}
	v, err := ops.Decode(line) // no duplicate key at any depth
	m, _ := v.(map[string]any)
	var r request
	r.Type, _ = m["type"].(string)
	r.Holder, _ = m["holder"].(string)
	r.Subject, _ = m["subject"].(string)
	if err != nil || len(m) != 2 || ops.CheckKeep(v, "") != nil || askedOf(&r) == "" {
		return Reply{}, false
	}
	return answer(s.rdb, &r), true
}

// askedOf is the subject that question r is about: a taint.get's holder, or a taint.subject's workspace, branch, snapshot or
// fact. It is "" for any other subject, and for a record.
func askedOf(r *request) string {
	switch {
	case r.Type == "taint.get" && isHolder(r.Holder) && validSubject(r.Holder):
		return r.Holder
	case r.Type == "taint.subject" && !isHolder(r.Subject) && validSubject(r.Subject):
		return r.Subject
	}
	return ""
}

// answer is the reply to question r out of db. A row that can't be read is AUDIT_UNAVAILABLE, never a clean subject.
func answer(db *sql.DB, r *request) Reply {
	of := askedOf(r)
	switch {
	case of == "" && r.Type == "taint.get":
		return Reply{Code: CodeBadRecord, Detail: "holder must be task:<id> or session:<id>"}
	case of == "":
		return Reply{Code: CodeBadRecord, Detail: "subject must be a workspace:, ref:, snap: or fact: subject"}
	}
	tx, err := db.Begin()
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	defer tx.Rollback()
	rep := Reply{OK: true}
	if r.Type == "taint.get" {
		rep.View, err = view(tx, of)
	} else {
		rep.Subject, err = lookup(tx, of)
	}
	if err != nil {
		return Reply{Code: CodeUnavailable, Detail: err.Error()}
	}
	return rep
}

// admitDiskFull: in disk-full mode only INTENTs (and their RESULTs) of admin ops that rootd took on rootd-admin.sock
// are ACKed, `task undo` included, plus rootd's records that only add taint or drop capability: TAINT, SUBJECT_ADD
// and writer removal. WRITER_ADD stays refused, so no task or attach starts.
func (s *Server) admitDiskFull(isRootd bool, r *request) bool {
	if !isRootd {
		return false
	}
	switch r.Type {
	case "INTENT":
		return r.Origin == "admin"
	case "RESULT":
		var origin sql.NullString
		s.db.QueryRow("SELECT origin FROM ops WHERE op_id=?", r.OpID).Scan(&origin)
		return origin.String == "admin"
	case "WRITER_DEL", "TAINT", "SUBJECT_ADD":
		return true
	}
	return false
}

func (s *Server) failed(err error) {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || strings.Contains(err.Error(), "disk is full") {
		s.enterDiskFull(err.Error())
	}
	s.logf("audit: %v", err)
}

// apply validates r and makes its taint.db changes in tx. A non-empty Code refuses it, and OK ACKs it with no record;
// after, if set, runs once the record has its seq.
func (s *Server) apply(tx *sql.Tx, p string, r *request, now int64) (Reply, func(int64) error, error) {
	bad := func(d string) (Reply, func(int64) error, error) {
		return Reply{Code: CodeBadRecord, Detail: d}, nil, nil
	}
	switch r.Type {
	case "INTENT":
		if r.OpID == "" || len(r.OpID) > 128 || r.Name == "" {
			return bad("INTENT needs opId and name")
		}
		// a denial's id would send whoever looks it up to a DENY record that isn't there (#575)
		if ids.Valid(r.OpID) && !ids.Is(ids.Op, r.OpID) && !ids.Is(ids.Pending, r.OpID) && !ids.Is(ids.Snap, r.OpID) {
			return bad("an INTENT's opId is the id of an op, of its pending row or of its snapshot")
		}
		if r.Workspace != "" && r.Name != "workspace.restore" {
			return bad("only a workspace.restore INTENT names a workspace")
		}
		for subj := range r.TaintEpochs {
			if !validSubject(subj) {
				return bad("bad subject in taintEpochs")
			}
		}
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM ops WHERE op_id=?", r.OpID).Scan(&n); err != nil {
			return Reply{}, nil, err
		}
		if n > 0 {
			return Reply{Code: CodeDuplicate}, nil, nil
		}
		moved, err := epochsMatch(tx, r.TaintEpochs)
		if err != nil {
			return Reply{}, nil, err
		}
		if len(moved) > 0 {
			return Reply{Code: CodeStale, Detail: "taint_moved", Moved: moved}, nil, nil
		}
		if why, err := boundIntent(tx, r); err != nil {
			return Reply{}, nil, err
		} else if why != "" {
			return bad(why)
		}
		var target, content string
		switch r.Name {
		case "taint.clear":
			target, content = r.Args.Subject, r.Args.ContentID
			// a human clears a workspace or a branch: a task or a session still holds what it read, a snapshot is cleared
			// with its workspace, and a fact has a review of its own (#951)
			if !strings.HasPrefix(target, "workspace:") && !strings.HasPrefix(target, "ref:") || !validSubject(target) || content == "" ||
				r.Origin != "admin" {
				return bad("taint.clear: an admin op on a workspace or a branch, with a contentId")
			}
			// only an approver's SSH signature over H clears a taint (§7, #951). auditd holds no approver key: rootd verified
			// the signature, and its form here stops a caller that skipped the approval. signedKeys took h and bound with it
			var sig map[string]string
			var bound struct{ Epoch int64 }
			json.Unmarshal(r.Sig, &sig)
			json.Unmarshal(r.Bound, &bound)
			if sig["kind"] != "ssh" || !reSSHSigner.MatchString(r.Signer) {
				return bad("taint.clear: its h must be signed by an approver's SSH key")
			}
			if bound.Epoch != r.TaintEpochs[target] { // bound.epoch starts at 1, so a subject with no epoch fails too
				return bad("taint.clear: taintEpochs must bind the subject's epoch, the bound.epoch that the human read")
			}
		case "workspace.restore":
			target, content = r.Workspace, r.Args.ID // the executor's own workspace (§5.3), keyed by its N
			n, ok := strings.CutPrefix(target, "workspace:"+r.Agent+"#")
			// only an approver's signature over H moves a workspace epoch (#360): a sig, an h and an approver signer
			if _, err := strconv.ParseUint(n, 10, 16); r.Agent == "" || !ok || err != nil || !validSubject(target) ||
				!validSubject("snap:"+content) || !approval.ValidH(r.H) || len(r.Sig) == 0 || !reApproverSigner.MatchString(r.Signer) {
				return bad("workspace.restore: a restore of the agent's workspace from a snapshot id, its h signed by an approver")
			}
			if err := restore(tx, target, "snap:"+content, "restore:"+content, now); err != nil {
				return Reply{}, nil, err
			}
		}
		// §5.3 read taint rule: a task's taintsOutput read taints the task in its INTENT's own transaction, so the ACK is
		// the taint commit and no output comes before it. Only a gate INTENT has a task: a human's read has none (#288).
		if o, ok := ops.Lookup(r.Name); ok && o.TaintsOutput && r.Origin == "gate" {
			if !validSubject("task:" + r.Task) {
				return bad(r.Name + ": a tainting read's INTENT from the gate names its task")
			}
			if err := raise(tx, "task:"+r.Task, "read:"+r.Name, now); err != nil {
				return Reply{}, nil, err
			}
		}
		return Reply{}, func(seq int64) error {
			_, err := tx.Exec("INSERT INTO ops(op_id, producer, name, origin, signer, target, content_id, epochs, intent_seq) VALUES(?,?,?,?,?,?,?,?,?)",
				r.OpID, p, r.Name, r.Origin, r.Signer, target, content, epochsJSON(r.TaintEpochs), seq)
			return err
		}, nil
	case "RESULT":
		var producer, name, target, content, epochs string
		var signer sql.NullString
		var rs sql.NullInt64
		err := tx.QueryRow("SELECT producer, name, signer, target, content_id, epochs, result_seq FROM ops WHERE op_id=?", r.OpID).
			Scan(&producer, &name, &signer, &target, &content, &epochs, &rs)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && producer != p) {
			return Reply{Code: CodeUnknownOp, Detail: "no ACKed INTENT from this producer has this opId"}, nil, nil
		}
		if err != nil {
			return Reply{}, nil, err
		}
		if rs.Valid {
			return Reply{Code: CodeDuplicate}, nil, nil
		}
		switch r.Status { // op.get hands it to rootd's reconcile
		case "executed", "failed", "indeterminate":
		default:
			return bad("RESULT status must be executed, failed or indeterminate")
		}
		if _, ok := ops.LookupCode(r.ErrorCode); r.ErrorCode != "" && !ok {
			return bad("RESULT errorCode must be a §5.6 code")
		}
		if err := sinkCheck(name, r.Outputs, "/outputs", true); err != nil {
			s.logf("audit: RESULT from %s NACKed: %v", p, err)
			return bad(err.Error())
		}
		var rep Reply
		status := r.Status
		if name == "taint.clear" && r.Status == "executed" {
			var ep map[string]int64
			json.Unmarshal([]byte(epochs), &ep)
			ok, err := clear(tx, target, ep[target], signer.String, content, now)
			if err != nil {
				return Reply{}, nil, err
			}
			if ok && strings.HasPrefix(target, "workspace:") {
				// the reviewed snapshot is the cleared content (§7 step 4)
				if sn, err := get(tx, "snap:"+content); err != nil {
					return Reply{}, nil, err
				} else if sn.Tainted {
					if _, err := clear(tx, sn.Subject, sn.Epoch, signer.String, content, now); err != nil {
						return Reply{}, nil, err
					}
				}
			}
			rep.Applied = &ok
			if !ok {
				rep.Detail = "taint_moved: the subject's epoch moved after the INTENT; it stays tainted"
				status = "failed" // so op.get says what this reply does, if rootd never gets it (#959)
			}
		}
		return rep, func(seq int64) error {
			_, err := tx.Exec("UPDATE ops SET result_seq=?, status=? WHERE op_id=?", seq, status, r.OpID)
			return err
		}, nil
	case "TAINT":
		if !validSubject(r.Subject) || r.Source == "" || len(r.Source) > 1024 {
			return bad("TAINT needs a subject and a source")
		}
		return Reply{}, nil, raise(tx, r.Subject, r.Source, now)
	case "READ_INTENT":
		if !validSubject(r.Reader) || !validSubject(r.Source) {
			return bad("READ_INTENT needs reader and source subjects")
		}
		src, err := get(tx, r.Source)
		if err != nil {
			return Reply{}, nil, err
		}
		if strings.HasPrefix(r.Source, "fact:") && !src.Tainted {
			// agentboxd asks only for a fact that it has as tainted. An ACK would let its text out to a reader that stays clean
			return bad("READ_INTENT: the ledger has this fact as clean")
		}
		// the epoch this read saw: the row stays as it is while the source's taint does not move (#843)
		if _, err := tx.Exec(`INSERT INTO reads(reader, source, epoch) VALUES(?,?,?) ON CONFLICT(reader, source) DO UPDATE SET
			epoch=excluded.epoch WHERE epoch<>excluded.epoch`, r.Reader, r.Source, src.Epoch); err != nil || !src.Tainted {
			return Reply{}, nil, err
		}
		if strings.HasPrefix(r.Reader, "task:") && strings.HasPrefix(r.Source, "ref:") {
			if _, err := tx.Exec("INSERT OR IGNORE INTO task_subjects(task, subject) VALUES(?,?)", r.Reader, r.Source); err != nil {
				return Reply{}, nil, err
			}
		}
		if fault.On("read-no-taint") {
			return Reply{Tainted: true}, nil, nil
		}
		return Reply{Tainted: true}, nil, raise(tx, r.Reader, "read:"+r.Source, now)
	case "WRITER_ADD":
		if !(strings.HasPrefix(r.Holder, "task:") || strings.HasPrefix(r.Holder, "session:")) || !validSubject(r.Holder) ||
			!strings.HasPrefix(r.Workspace, "workspace:") || !validSubject(r.Workspace) {
			return bad("WRITER_ADD needs a task: or session: holder and a workspace: subject")
		}
		if _, err := tx.Exec("INSERT INTO writers(holder, workspace) VALUES(?,?) ON CONFLICT(holder) DO UPDATE SET workspace=excluded.workspace", r.Holder, r.Workspace); err != nil {
			return Reply{}, nil, err
		}
		h, err := get(tx, r.Holder)
		if err != nil || !h.Tainted {
			return Reply{}, nil, err
		}
		return Reply{}, nil, raise(tx, r.Workspace, "writer:"+r.Holder, now) // a tainted holder taints what it mounts
	case "WRITER_DEL":
		_, err := tx.Exec("DELETE FROM writers WHERE holder=?", r.Holder)
		return Reply{}, nil, err
	case "SUBJECT_ADD":
		if !validSubject(r.Task) || !validSubject(r.Subject) {
			return bad("SUBJECT_ADD needs task and subject")
		}
		_, err := tx.Exec("INSERT OR IGNORE INTO task_subjects(task, subject) VALUES(?,?)", r.Task, r.Subject)
		return Reply{}, nil, err
	case "LLM":
		if why, err := llmContradicts(tx, r.Task, r.RequestTainted); why != "" || err != nil {
			return Reply{Code: CodeBadRecord, Detail: why}, nil, err
		}
	}
	return Reply{}, nil, nil // best-effort records: logged only
}

// recordKeys are the only top-level keys an INTENT, RESULT or QUOTE may carry: anything else would reach the chain
// with no class check.
var recordKeys = map[string]map[string]bool{
	"INTENT": keySet("type", "opId", "name", "origin", "signer", "agent", "workspace", "task", "chain", "args", "taintEpochs",
		"ts", "h", "bound", "sig", "batch", "batchH", "policyId"),
	"RESULT": keySet("type", "opId", "name", "status", "errorCode", "outputs", "detail", "changed", "batch", "batchH"),
	"QUOTE":  keySet("type", "task", "trace", "agent", "items", "taskCounters", "traceCounters", "ts"),
}

// quoteItemKeys are a QUOTE item's keys (§9): the op priced, its args with the op's audit classes applied, and the
// price.
var quoteItemKeys = keySet("name", "args", "cost", "reason", "exact", "batchAdmissionDeny")

// checkQuote is §9's sink check of a QUOTE record's items (#356), as an INTENT's args get: each item is an object of
// quoteItemKeys, its name an op an agent may call, and its args carry that op's audit classes (sinkCheck).
func checkQuote(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return errors.New("/items: not a list of objects")
	}
	for i, it := range items {
		at := "/items/" + strconv.Itoa(i)
		for k := range it {
			if !quoteItemKeys[k] {
				return fmt.Errorf("%s/%s: not a QUOTE item field", at, ops.Escape(k))
			}
		}
		var name string
		json.Unmarshal(it["name"], &name)
		if o, ok := ops.Lookup(name); !ok || !o.AgentCallable() {
			return fmt.Errorf("%s/name: not an op an agent may call", at)
		}
		if err := sinkCheck(name, it["args"], at+"/args", false); err != nil {
			return err
		}
	}
	return nil
}

// signedKeys checks the keys a pending op's INTENT and RESULT add (§9 Records) and their pairing: h and bound come
// together, from the row; a sig needs h and a signer; batch and batchH come together, and a member's INTENT also
// carries its own h; a policyId, the standing push policy or the update policy a run row ran under, is a pending id
// with h and a signer, the policy's, and no sig (#303, #744). They belong to a pending op's records only, which rootd
// alone logs.
func signedKeys(r *request, v any) error {
	rec, _ := v.(map[string]any)
	has := func(k string) bool { _, ok := rec[k]; return ok }
	if !has("h") && !has("bound") && !has("sig") && !has("batch") && !has("batchH") && !has("policyId") {
		return nil
	}
	h, _ := rec["h"].(string)
	bh, _ := rec["batchH"].(string)
	pid, _ := rec["policyId"].(string)
	switch {
	case !strings.HasPrefix(r.OpID, ids.Pending+"_"):
		return errors.New("h, bound, sig, batch, batchH and policyId belong to a pending op's records")
	case has("policyId") && (!ids.Is(ids.Pending, pid) || !has("h") || r.Signer == "" || has("sig")):
		return errors.New("a policyId is a pending id, with h and a signer and no sig")
	case has("h") != has("bound"):
		return errors.New("h and bound come together")
	case has("sig") && (!has("h") || r.Signer == ""):
		return errors.New("a sig needs h and a signer")
	case has("batch") != has("batchH"):
		return errors.New("batch and batchH come together")
	case r.Type == "INTENT" && has("batch") && !has("h"):
		return errors.New("a batch member's INTENT carries its h")
	case has("h") && !approval.ValidH(h), has("batchH") && !approval.ValidH(bh):
		return errors.New("/h, /batchH: 64 lowercase hex digits")
	}
	if has("bound") { // the op's own bound schema (#737): one rule for every op can't tell a hash from a slice of a diff
		if err := approval.CheckBound(r.Name, rec["bound"]); err != nil {
			return err
		}
	}
	if has("batch") {
		if err := approval.CheckBatch(rec["batch"]); err != nil {
			return err
		}
	}
	if has("sig") {
		return checkSig(rec["sig"])
	}
	return nil
}

// checkSig is an approval's signature as its INTENT keeps it: {kind: ssh, armored}, the SSHSIG in its armor, or kind
// webauthn with the assertion's parts; each part a string of at most 1 KiB (the decided signature cap).
func checkSig(v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return errors.New("/sig: not an object")
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if s, ok := m[k].(string); !ok || s == "" || len(s) > ops.MaxKeep {
			return fmt.Errorf("/sig/%s: not a string of 1 to %d bytes", ops.Escape(k), ops.MaxKeep)
		}
	}
	switch m["kind"] {
	case "ssh":
		if _, ok := m["armored"]; !ok || len(m) != 2 {
			return errors.New("/sig: an ssh signature is {kind, armored}")
		}
	case "webauthn":
		if len(m) < 2 {
			return errors.New("/sig: a webauthn signature has its assertion's parts")
		}
	default:
		return errors.New("/sig/kind: not ssh or webauthn")
	}
	return nil
}

// readKeys are the record keys auditd acts on: request's JSON names. Handle refuses tainted and epoch before it.
var readKeys = func() map[string]bool {
	m := map[string]bool{}
	t := reflect.TypeOf(request{})
	for i := range t.NumField() {
		m[strings.Split(t.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	return m
}()

func keySet(ks ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range ks {
		m[k] = true
	}
	return m
}

// checkKeys refuses a key that differs from one auditd reads only by case: Go's struct decoding would act on it while
// the exact-key checks skip it. INTENT and RESULT take only recordKeys, and a TAINT's count is auditd's own (#892).
func checkKeys(typ string, raw map[string]json.RawMessage) error {
	for k := range raw {
		if allow := recordKeys[typ]; allow != nil && !allow[k] {
			return fmt.Errorf("/%s: not an %s field", ops.Escape(k), typ)
		}
		if typ == "TAINT" && strings.EqualFold(k, "count") {
			return fmt.Errorf("/%s: auditd counts a TAINT's repeats", ops.Escape(k))
		}
		if !readKeys[k] {
			for rk := range readKeys {
				if strings.EqualFold(k, rk) {
					return fmt.Errorf("/%s: a case variant of %q", ops.Escape(k), rk)
				}
			}
		}
	}
	return nil
}

// sinkCheck is §9's enforcement at the sink: a registry op's args (or outputs) must carry its audit classes applied,
// so no drop-class field, every hash-class field as {sha256, len}, nothing undeclared, and no keep string over 1 KiB.
// A name outside the registry has no schema, so it is refused.
func sinkCheck(name string, raw json.RawMessage, at string, out bool) error {
	o, ok := ops.Lookup(name)
	if !ok {
		return fmt.Errorf("/name: not a registry op")
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	v, err := ops.Decode(raw)
	if err != nil {
		return fmt.Errorf("%s: not JSON", at)
	}
	fs := o.Args
	if out {
		fs = o.Out
	}
	return ops.CheckAudit(o, fs, v, at)
}

// violation logs a broken taint write rule or op producer rule, without the record's content (it may hold anything),
// and refuses it.
func (s *Server) violation(p string, uid uint32, pid int32, line []byte, why string) Reply {
	s.logf("audit: violation from %s (uid %d, pid %d): %s", p, uid, pid, why)
	if !s.diskFull && s.ready() == nil {
		b, _ := json.Marshal(map[string]any{"producer": p, "reason": why, "sha256": lineHash(line), "len": len(line)})
		if _, err := s.append(TypeViolation, "auditd", uint32(os.Getuid()), 0, b); err != nil {
			s.failed(err)
		}
	}
	return Reply{Code: CodeViolation, Detail: why}
}

// Serve accepts producer p's connections on l. Each connection is checked with SO_PEERCRED once, then sends request
// lines and gets one reply line each.
func (s *Server) Serve(l net.Listener, p Producer) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go s.conn(c.(*net.UnixConn), p)
	}
}

func (s *Server) conn(c *net.UnixConn, p Producer) {
	defer c.Close()
	uid, pid, err := peerCred(c)
	if err != nil || uid != p.UID {
		s.logf("audit: %s.sock: refused peer uid %d pid %d (want uid %d): %v", p.Name, uid, pid, p.UID, err)
		b, _ := json.Marshal(Reply{Code: CodeNotAllowed, Detail: "peer uid is not this socket's producer"})
		c.Write(append(b, '\n'))
		// read the request off before closing, so the peer's write cannot meet a closed socket (EPIPE) and it reads
		// the NACK (#170); the deadline and the cap bound what a refused peer can hold
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, fdFree{c}, maxRecord+1)
		return
	}
	br := bufio.NewReaderSize(fdFree{c}, 64<<10)
	for {
		line, err := readLine(br, maxRecord)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logf("audit: %s.sock pid %d: %v", p.Name, pid, err)
			}
			return
		}
		b, _ := json.Marshal(s.Handle(p.Name, uid, pid, line))
		if _, err := c.Write(append(b, '\n')); err != nil {
			return
		}
	}
}

// Close closes taint.db and the open segment.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.f != nil {
		err = s.f.Close()
	}
	if s.db != nil {
		err = errors.Join(err, s.db.Close())
	}
	if s.rdb != nil {
		err = errors.Join(err, s.rdb.Close())
	}
	return err
}
