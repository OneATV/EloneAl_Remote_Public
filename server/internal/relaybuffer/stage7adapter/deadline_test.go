//go:build stage7_adapter_candidate

package stage7adapter

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Recording fake only: no listeners, sockets, real keys or network I/O.
type recordedConn struct {
	read, write time.Time
	sets, closes int
	failSet int
	closeError error
	afterSet func()
}

func (c *recordedConn) set() error {
	c.sets++
	if c.sets == c.failSet {
		return errors.New("injected setter failure")
	}
	if c.afterSet != nil { c.afterSet() }
	return nil
}
func (c *recordedConn) SetDeadline(t time.Time) error {
	if err := c.set(); err != nil { return err }
	c.read, c.write = t, t
	return nil
}
func (c *recordedConn) SetReadDeadline(t time.Time) error {
	if err := c.set(); err != nil { return err }
	c.read = t
	return nil
}
func (c *recordedConn) SetWriteDeadline(t time.Time) error {
	if err := c.set(); err != nil { return err }
	c.write = t
	return nil
}
func (c *recordedConn) Close() error { c.closes++; return c.closeError }
func (c *recordedConn) LocalAddr() net.Addr { return nil }
func (c *recordedConn) RemoteAddr() net.Addr { return nil }
func (c *recordedConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *recordedConn) Write(p []byte) (int, error) { return len(p), nil }

func fixture(t *testing.T) (*deadlineGuard, *recordedConn, *time.Time, *int) {
	t.Helper()
	raw := &recordedConn{}
	now := time.Now()
	released := 0
	g, err := newDeadlineGuard(raw, now, func() time.Time { return now }, func() { released++ })
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { _ = g.Close() })
	return g, raw, &now, &released
}

func requireTime(t *testing.T, got, want time.Time) {
	t.Helper()
	if !got.Equal(want) { t.Fatalf("got %v want %v", got, want) }
}

func TestLegacyRestoresRequestedAndCannotPromote(t *testing.T) {
	g, raw, now, released := fixture(t)
	start := *now
	if err := g.SetDeadline(start.Add(25*time.Second)); err != nil { t.Fatal(err) }
	if err := g.SetReadDeadline(time.Time{}); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, start.Add(preclassLimit))
	requireTime(t, raw.write, start.Add(preclassLimit))
	*now = start.Add(preclassLimit-time.Second)
	if err := g.selectLegacy(); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, time.Time{})
	requireTime(t, raw.write, start.Add(25*time.Second))
	*now = start.Add(preclassLimit+time.Second)
	if err := g.SetDeadline(time.Time{}); err != nil { t.Fatal(err) }
	requireTime(t, raw.write, time.Time{})
	if err := g.selectControl(start.Add(120*time.Second)); err == nil { t.Fatal("cross-mode promotion") }
	if *released != 1 || raw.closes != 1 { t.Fatal("close ownership") }
	_ = g.Close()
	if *released != 1 || raw.closes != 1 { t.Fatal("duplicate close") }
}

func TestControlPhasesAndAbortClear(t *testing.T) {
	g, raw, now, _ := fixture(t)
	start := *now
	run := start.Add(120*time.Second)
	if err := g.selectControl(run); err != nil { t.Fatal(err) }
	if err := g.SetReadDeadline(start.Add(-time.Second)); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, start.Add(-time.Second))
	if err := g.SetDeadline(time.Time{}); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, start.Add(preclassLimit))
	*now = start.Add(preclassLimit-time.Second)
	finishFixtureUpgrade(t, g, controlUpgrade)
	requireTime(t, raw.write, start.Add(controlProofLimit))
	*now = start.Add(controlProofLimit-time.Second)
	if err := g.controlAuthenticated(); err != nil { t.Fatal(err) }
	requireTime(t, raw.write, run)
	if err := g.SetWriteDeadline(run.Add(time.Hour)); err != nil { t.Fatal(err) }
	requireTime(t, raw.write, run)
	*now = run
	if _, err := g.Write([]byte{1}); err == nil { t.Fatal("write at run expiry") }
}

func TestDataOriginalReservationAndPairDeadline(t *testing.T) {
	g, raw, now, _ := fixture(t)
	start := *now
	*now = start.Add(3*time.Second)
	reserved := *now
	run := start.Add(120*time.Second)
	if err := g.selectData(reserved, run); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, reserved.Add(3*time.Second))
	finishFixtureUpgrade(t, g, dataUpgrade)
	*now = reserved.Add(500*time.Millisecond)
	pair := reserved.Add(6*time.Second)
	if err := g.dataValidated(reserved.Add(3*time.Second), pair); err != nil { t.Fatal(err) }
	requireTime(t, raw.read, pair)
	if err := g.SetDeadline(time.Time{}); err != nil { t.Fatal(err) }
	requireTime(t, raw.write, pair)
	if err := g.dataValidated(reserved.Add(3*time.Second), pair); err == nil { t.Fatal("second attach promotion") }
}

func TestExpiryAndFailureAreTerminal(t *testing.T) {
	t.Run("preclassification equality", func(t *testing.T) {
		g, _, now, released := fixture(t)
		*now = now.Add(preclassLimit)
		if err := g.selectLegacy(); err == nil { t.Fatal("late classification") }
		if *released != 1 { t.Fatal("token not returned") }
	})
	t.Run("expired requested legacy deadline", func(t *testing.T) {
		g, _, now, _ := fixture(t)
		if err := g.SetReadDeadline(*now); err != nil { t.Fatal(err) }
		if err := g.selectLegacy(); err == nil { t.Fatal("expired legacy request") }
	})
	t.Run("legacy deadline expires during restore", func(t *testing.T) {
		g, raw, now, released := fixture(t)
		start := *now
		if err := g.SetReadDeadline(start.Add(time.Second)); err != nil { t.Fatal(err) }
		raw.afterSet = func() { *now = start.Add(time.Second) }
		if err := g.selectLegacy(); err == nil { t.Fatal("late legacy handoff") }
		if raw.closes != 1 || *released != 1 { t.Fatal("close accounting") }
	})
	t.Run("control upgrade expires during promotion", func(t *testing.T) {
		g, raw, now, released := fixture(t)
		start := *now
		if err := g.selectControl(start.Add(time.Minute)); err != nil { t.Fatal(err) }
		*now = start.Add(preclassLimit-time.Second)
		if err := g.claimUpgrade(controlUpgrade); err != nil { t.Fatal(err) }
		if err := g.armUpgradeWrite(); err != nil { t.Fatal(err) }
		raw.afterSet = func() { *now = start.Add(preclassLimit) }
		if err := g.completeUpgrade(); err == nil || g.upgradeDone { t.Fatal("late phase promotion") }
		if raw.closes != 1 || *released != 1 { t.Fatal("close accounting") }
	})
	t.Run("ticket equality", func(t *testing.T) {
		g, _, now, _ := fixture(t)
		start := *now
		if err := g.selectData(start, start.Add(time.Minute)); err != nil { t.Fatal(err) }
		finishFixtureUpgrade(t, g, dataUpgrade)
		*now = start.Add(500*time.Millisecond)
		if err := g.dataValidated(*now, start.Add(4*time.Second)); err == nil { t.Fatal("expired ticket") }
	})
	t.Run("second setter failure", func(t *testing.T) {
		g, raw, _, released := fixture(t)
		raw.failSet = raw.sets + 2
		if err := g.selectLegacy(); err == nil { t.Fatal("setter failure ignored") }
		if err := g.SetDeadline(time.Time{}); err == nil { t.Fatal("revived terminal guard") }
		if raw.closes != 1 || *released != 1 { t.Fatal("close accounting") }
	})
	t.Run("uncertain raw close", func(t *testing.T) {
		g, raw, _, released := fixture(t)
		raw.closeError = errors.New("uncertain close")
		if err := g.Close(); err == nil { t.Fatal("close error hidden") }
		_ = g.Close()
		if raw.closes != 1 || *released != 0 { t.Fatal("uncertain close refunded token") }
	})
}

func finishFixtureUpgrade(t *testing.T, g *deadlineGuard, p phase) {
	t.Helper()
	if err := g.claimUpgrade(p); err != nil { t.Fatal(err) }
	if err := g.armUpgradeWrite(); err != nil { t.Fatal(err) }
	if err := g.completeUpgrade(); err != nil { t.Fatal(err) }
}

func TestTicketExpiryDuringPromotion(t *testing.T) {
	g, raw, now, released := fixture(t)
	start := *now
	if err := g.selectData(start,start.Add(time.Minute)); err != nil { t.Fatal(err) }
	finishFixtureUpgrade(t,g,dataUpgrade)
	ticketUntil := start.Add(500*time.Millisecond)
	raw.afterSet = func() { *now = ticketUntil }
	if err := g.dataValidated(ticketUntil,start.Add(4*time.Second)); err == nil { t.Fatal("late ticket promotion") }
	if raw.closes != 1 || *released != 1 { t.Fatal("close accounting") }
}
