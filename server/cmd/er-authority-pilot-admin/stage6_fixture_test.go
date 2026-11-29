//go:build closed_pilot_candidate && stage6_fixture

package main

import (
    "context"
    "database/sql"
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "elonealremote/server/internal/sessionauth"
    "github.com/go-sql-driver/mysql"
)

// Separate disposable, non-networked MySQL instance only. Synthetic
// identities and local calls; no deployed Authority or actual client keys.
func TestStage6QuarantineIsolatedMySQL(t *testing.T) {
    dir := os.Getenv("ER_STAGE6_FIXTURE_DIR")
    if !filepath.IsAbs(dir) || !strings.HasPrefix(dir, "/tmp/eloneal-stage6-") ||
        filepath.Clean(dir) != dir || filepath.Dir(dir) != "/tmp" {
        t.Fatal("explicit disposable fixture directory required")
    }
    if _, err := os.Stat(filepath.Join(dir, "fixture-only")); err != nil {
        t.Fatal("missing isolated fixture marker")
    }
    socket := filepath.Join(dir, "mysql.sock")
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()
    open := func(user string) *sql.DB {
        cfg := mysql.NewConfig()
        cfg.User, cfg.Net, cfg.Addr, cfg.DBName = user, "unix", socket, "eloneal_authority"
        cfg.Timeout = 2*time.Second
        db, err := sql.Open("mysql", cfg.FormatDSN())
        if err != nil { t.Fatal(err) }
        t.Cleanup(func(){ db.Close() })
        return db
    }
    root := open("root")
    var actualDir, actualSocket string
    var noNetwork int
    if err := root.QueryRowContext(ctx, "SELECT @@datadir,@@socket,@@skip_networking").Scan(&actualDir,&actualSocket,&noNetwork); err != nil ||
        filepath.Clean(actualDir) != filepath.Join(dir,"data") || actualSocket != socket || noNetwork != 1 {
        t.Fatal("refusing non-fixture MySQL", err)
    }
    runtime, admin := open("er_stage6_runtime"), open("er_stage6_admin")
    exec := func(db *sql.DB, q string, args ...any) {
        t.Helper()
        if _,err := db.ExecContext(ctx,q,args...); err != nil { t.Fatal(err) }
    }
    var count int
    if err := root.QueryRowContext(ctx,"SELECT COUNT(*) FROM eloneal_authority.session_meta").Scan(&count); err != nil || count != 0 {
        t.Fatal("fixture must be empty",err)
    }
    c := sessionauth.Context{Deployment:sessionauth.Token{1},Request:sessionauth.Token{2},
        Viewer:sessionauth.Endpoint{ID:"123456789",Leaf:sessionauth.Token{3}},
        Host:sessionauth.Endpoint{ID:"987654321",Leaf:sessionauth.Token{4}}}
    exec(root,"INSERT INTO eloneal_authority.session_meta VALUES (?,1,2,0)",c.Deployment[:])
    for i, e := range []sessionauth.Endpoint{c.Viewer,c.Host} {
        installation := [16]byte{byte(i+1)}
        exec(root,"INSERT INTO eloneal_authority.session_installations VALUES (?,?,?,2,?,1,1,1)",
            installation[:],c.Deployment[:],e.ID,e.Leaf[:])
    }
    // Fixture starts from a synthetic eligible policy; this is not an
    // activation or enrollment test. Exercise real SQL policy and finalizer.
    if err := sessionauth.CheckClosedPilotStore(ctx,runtime,c.Deployment,1); err != nil { t.Fatal("fixture preflight",err) }
    gateDir := t.TempDir()
    permit := append([]byte("ELONEAL-CLOSED-PILOT/1\x00"),c.Deployment[:]...)
    permit = append(permit,0,0,0,0,0,0,0,1)
    if err := os.WriteFile(filepath.Join(gateDir,"closed-pilot-start.permit"),permit,0600); err != nil { t.Fatal(err) }
    gate,err := sessionauth.ConsumePilotStartup(gateDir,c.Deployment,1)
    if err != nil { t.Fatal(err) }
    a,err := sessionauth.NewClosedPilotPolicy(runtime,c.Deployment,1,gate,8,
        func(context.Context,sessionauth.Context)error{return nil}) // synthetic certificate veto only
    if err != nil { t.Fatal(err) }
    v,h := sessionauth.Principal{Endpoint:c.Viewer},sessionauth.Principal{Endpoint:c.Host}
    first,err := a.Join(ctx,c,v)
    if err != nil || first.Ready { t.Fatal("initial Join",err) }
    second,err := a.Join(ctx,c,h)
    if err != nil || !second.Ready || second.Lease <= 0 || second.Lease > sessionauth.Freshness { t.Fatal("paired Join",err) }
    renewed,err := a.Renew(ctx,c,v,first.Attempt,first.Challenge)
    if err != nil || !renewed.Ready { t.Fatal("positive Renew",err) }
    var op [16]byte; op[0]=1
    // Real admin quarantine transaction, real restricted admin identity.
    if err := apply(ctx,admin,verified{deployment:c.Deployment[:],operation:op[:],epoch:1,revision:2},"quarantine",[32]byte{5}); err != nil { t.Fatal("quarantine",err) }
    if _,err := a.Renew(ctx,c,v,renewed.Attempt,renewed.Challenge); !errors.Is(err,sessionauth.ErrDenied) { t.Fatal("viewer renewal not denied",err) }
    if _,err := a.Renew(ctx,c,h,second.Attempt,second.Challenge); !errors.Is(err,sessionauth.ErrDenied) { t.Fatal("host renewal not denied",err) }
    next := c; next.Request=sessionauth.Token{9}
    if _,err := a.Join(ctx,next,v); !errors.Is(err,sessionauth.ErrDenied) { t.Fatal("fresh Join not denied",err) }
    var revision,q,claims,audits int
    if err := root.QueryRowContext(ctx,"SELECT policy_revision,quarantined FROM eloneal_authority.session_meta WHERE deployment_id=?",c.Deployment[:]).Scan(&revision,&q); err != nil || revision!=3 || q!=1 { t.Fatal("quarantine meta",err) }
    if err := root.QueryRowContext(ctx,"SELECT COUNT(*) FROM eloneal_authority.session_requests WHERE deployment_id=?",c.Deployment[:]).Scan(&claims); err != nil || claims!=1 { t.Fatal("claim history",err) }
    if err := root.QueryRowContext(ctx,"SELECT COUNT(*) FROM eloneal_authority.session_policy_audit WHERE deployment_id=? AND old_revision=2 AND new_revision=3 AND operation_kind=2",c.Deployment[:]).Scan(&audits); err != nil || audits!=1 { t.Fatal("audit history",err) }
    if err := sessionauth.CheckClosedPilotStore(ctx,runtime,c.Deployment,1); !errors.Is(err,sessionauth.ErrDenied) { t.Fatal("quarantined restart preflight not denied",err) }
    t.Log("QUARANTINE PASS: both renewals and fresh Join denied; claim and audit preserved; restart denied")
}
