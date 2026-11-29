//go:build linux && stage7_adapter_candidate

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"elonealremote/server/internal/httpapi"
	"elonealremote/server/internal/identity"
	"elonealremote/server/internal/presence"
	"elonealremote/server/internal/publicapi"
	"elonealremote/server/internal/quickregistry"
	"elonealremote/server/internal/stage7launch"
)

func stage7Entry(args []string){
	in,err:=stage7launch.LoadArgs(args)
	if err!=nil{log.Fatal("Stage 7 Relay configuration denied")}
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM,syscall.SIGUSR2)
	defer stop()
	if err:=runStage7Relay(ctx,in);err!=nil{log.Fatal("Stage 7 Relay startup or runtime denied")}
}

// Private-perimeter attended registration uses proof of possession and the durable registry.
// No device cohort is compiled into the relay.
func runStage7Relay(ctx context.Context,in stage7launch.Config)error{
	if ctx.Err()!=nil{return stage7launch.ErrDenied}
	cert,err:=tls.LoadX509KeyPair(in.RelayCert,in.RelayKey)
	if err!=nil || len(cert.Certificate)==0 || sha256.Sum256(cert.Certificate[0])!=in.RelayLeaf{return stage7launch.ErrDenied}
	for _,der:=range cert.Certificate{
		c,e:=x509.ParseCertificate(der)
		if e!=nil{return stage7launch.ErrDenied}
		if k,ok:=c.PublicKey.(ed25519.PublicKey);ok{
			matched:=false
			for _,approved:=range in.OtherKeys{if k.Equal(ed25519.PublicKey(approved[:])){matched=true}}
			if !matched || k.Equal(ed25519.PublicKey(in.TimePublic[:])){return stage7launch.ErrDenied}
		}
	}
	raw,err:=stage7launch.ReadPublic(in.RelayDescriptor,64<<10)
	if err!=nil || sha256.Sum256(raw)!=in.Descriptor{return stage7launch.ErrDenied}
	discovery,err:=publicapi.Stage7PinnedDiscovery(raw,in.Server,httpapi.Version,in.Deployment,true)
	if err!=nil{return err}
	dsn:=os.Getenv("ELONEAL_MYSQL_DSN")
	if dsn==""{return stage7launch.ErrDenied}
	db,err:=sql.Open("mysql",dsn)
	if err!=nil{return stage7launch.ErrDenied}
	defer db.Close()
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	check,cancel:=context.WithTimeout(ctx,5*time.Second)
	err=db.PingContext(check)
	cancel()
	if err!=nil{return stage7launch.ErrDenied}
	store:=&quickregistry.Store{DB:db}
	registration,err:=identity.NewService(store,in.Server)
	if err!=nil{return err}
	lookup:=store.ActiveID
	// Normal service startup after preparation. No manual enable signal.
	// Serve until service shutdown; individual transport deadlines remain.
	if ctx.Err()!=nil{return stage7launch.ErrDenied}
	l,err:=net.ListenTCP("tcp4",net.TCPAddrFromAddrPort(in.Relay))
	if err!=nil{return err}
	defer l.Close()
	return publicapi.ServeStage7Relay(ctx,l,publicapi.Stage7RelayInputs{
		Bind:in.Relay,Server:in.Server,Host:net.JoinHostPort(in.Server,"43871"),Version:httpapi.Version,
		Certificate:cert,Enrollment:httpapi.NewHandlerWithRegistration(registration,nil),
		Lookup:lookup,Registry:presence.New(),MaxKnown:0,Discovery:discovery,
	})
}
