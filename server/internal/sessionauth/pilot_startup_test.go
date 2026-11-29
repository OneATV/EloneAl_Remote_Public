package sessionauth

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func TestClosedPilotStartupGate(t *testing.T) {
	if runtime.GOOS!="linux" { t.Skip("Linux authority filesystem profile") }
	dir:=t.TempDir()
	if err:=os.Chmod(dir,0700);err!=nil {t.Fatal(err)}
	dep:=Token{1}
	if _,err:=ConsumePilotStartup(dir,dep,7);err==nil {t.Fatal("missing permit")}
	b:=make([]byte,len(pilotMagic)+40)
	copy(b,pilotMagic)
	copy(b[len(pilotMagic):],dep[:])
	binary.BigEndian.PutUint64(b[len(pilotMagic)+32:],7)
	if err:=os.WriteFile(filepath.Join(dir,pilotPermitName),b,0600);err!=nil {t.Fatal(err)}
	if _,err:=ConsumePilotStartup(dir,dep,8);err==nil {t.Fatal("wrong epoch")}
	if _,err:=ConsumePilotStartup(dir,Token{2},7);err==nil {t.Fatal("wrong deployment")}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i:=0;i<8;i++ {
		wg.Add(1)
		go func(){
			defer wg.Done()
			g,err:=ConsumePilotStartup(dir,dep,7)
			if err==nil {
				if !g.matches(dep,7) || g.matches(dep,8) {t.Error("wrong gate binding")}
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load()!=1 {t.Fatalf("startup winners: %d",winners.Load())}
	if _,err:=ConsumePilotStartup(dir,dep,7);err==nil {t.Fatal("restart reused permit")}
}
