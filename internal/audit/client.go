package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// NACK is auditd's refusal of a record. It has no effect in auditd's ledger, so an op whose INTENT was refused gets
// UNKNOWN_OP for its RESULT. With AUDIT_UNAVAILABLE the chain may have the record all the same.
type NACK struct{ Code string }

func (e *NACK) Error() string { return "audit: NACK " + e.Code }

// ErrNotSent marks a record that auditd never got: its socket refused the connection, or the line broke off. Any other
// error of Send but a *NACK is a lost answer, so the record may be in the chain.
var ErrNotSent = errors.New("audit: not sent")

// Send is a producer's one record: it writes rec on its producer socket and returns nil only on the ACK, so an effect
// that waits on it runs only after the record is durable (§9).
func Send(sock string, rec map[string]any) error {
	_, err := Ask(sock, rec)
	return err
}

// Ask is Send, with what the ACK says.
func Ask(sock string, rec map[string]any) (Reply, error) {
	var rep Reply
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return rep, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b, err := json.Marshal(rec)
	if err != nil {
		return rep, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		return rep, fmt.Errorf("%w: %w", ErrNotSent, err) // auditd takes only a line that ends
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &rep) != nil {
		return rep, fmt.Errorf("audit: no reply: %v", err)
	}
	if !rep.OK {
		return rep, &NACK{rep.Code}
	}
	return rep, nil
}
