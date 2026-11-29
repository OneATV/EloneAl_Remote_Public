//go:build linux && closed_pilot_candidate

package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"elonealremote/server/internal/stage7launch"
)

func stage7Entry(args []string){
	in,err:=stage7launch.LoadArgs(args)
	if err!=nil{log.Fatal("Stage 7 Authority configuration denied")}
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM,syscall.SIGUSR2)
	defer stop()
	if err:=runStage7Authority(ctx,in);err!=nil{log.Fatal("Stage 7 Authority startup or runtime denied")}
}

func runStage7Authority(ctx context.Context,in stage7launch.Config)error{
	if ctx.Err()!=nil || !freezeProvisioning() || enrollmentConfigured(){return stage7launch.ErrDenied}
	a,err:=net.ListenTCP("tcp4",net.TCPAddrFromAddrPort(in.Authority))
	if err!=nil{return err}
	defer a.Close()
	b,err:=net.ListenTCP("tcp4",net.TCPAddrFromAddrPort(in.Time))
	if err!=nil{return err}
	defer b.Close()
	return composeStage7Server(ctx,stage7ServerInputs{
		dir:in.AuthorityDir,authority:in.Authority,descriptor:in.Descriptor,
		time:stage7TimeConfig{deployment:in.Deployment,bind:in.Time,upstream:in.Upstream,public:in.TimePublic,forbidden:in.OtherKeys},
	},a,b)
}
