package sessionauth

import "testing"

func TestPilotGateCannotConstructTwice(t *testing.T) {
	g:=&PilotStartupGate{deployment:Token{1},epoch:7}
	if g.take(Token{2},7) || g.take(Token{1},8) {t.Fatal("wrong scope consumed gate")}
	if !g.take(Token{1},7) || g.take(Token{1},7) {t.Fatal("gate must be single use")}
}
