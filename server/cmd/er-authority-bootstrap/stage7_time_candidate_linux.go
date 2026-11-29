//go:build linux && closed_pilot_candidate

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"elonealremote/server/internal/trustedtime"
)

var errStage7Time = errors.New("stage7 time startup denied")

// Inputs are supplied by an independently authenticated deployment owner,
// never by a remote request. Chrony configuration/upstream authentication,
// trusted parent directory custody and firewall are operational admission
// prerequisites. No main/flag/env producer or automatic key generation.
type stage7TimeConfig struct {
	deployment [32]byte
	bind, upstream netip.AddrPort
	public [32]byte
	// Independently approved raw Ed25519 public keys of the relay TLS
	// identity, Authority HTTPS leaf/root, endpoint CA and discovery
	// TLS identity. Include all Ed25519 keys used by those roles.
	// Non-Ed25519 TLS keys cannot equal the time key.
	forbidden [][32]byte
}

func (c stage7TimeConfig) validate(authority netip.AddrPort, deployment [32]byte)error{
	if deployment==([32]byte{}) || c.deployment!=deployment ||
		c.public==([32]byte{}) || !authority.IsValid() ||
		!authority.Addr().Is4() || !authority.Addr().IsPrivate() || authority.Port()==0 ||
		!c.bind.IsValid() || !c.bind.Addr().Is4() || !c.bind.Addr().IsPrivate() ||
		c.bind.Port()==0 || c.bind.Port()==authority.Port() ||
		!c.upstream.IsValid() || !c.upstream.Addr().Is4() ||
		c.upstream.Port()!=123 || c.upstream.Addr().IsUnspecified() ||
		c.upstream.Addr().IsLoopback() || c.upstream.Addr().IsMulticast() ||
		len(c.forbidden)<3 || len(c.forbidden)>32{return errStage7Time}
	for _,k:=range c.forbidden{
		if k==([32]byte{}) || k==c.public{return errStage7Time}
	}
	return nil
}

// Linux read-only bounded open relative to an already opened protected
// directory. No final symlink traversal or check/open path replacement.
// The administrator must also protect all parent directories. Never
// reuse loadKey on a user-selected arbitrary path.
func readStage7TimeKey(dir string)(ed25519.PrivateKey,error){
	if !filepath.IsAbs(dir) || filepath.Clean(dir)!=dir{return nil,errStage7Time}
	fd,err:=syscall.Open(dir,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
	if err!=nil{return nil,errStage7Time}
	defer syscall.Close(fd)
	var ds syscall.Stat_t
	if syscall.Fstat(fd,&ds)!=nil || ds.Mode&syscall.S_IFMT!=syscall.S_IFDIR ||
		ds.Mode&07777!=0700 || ds.Uid!=uint32(os.Geteuid()){
		return nil,errStage7Time
	}
	kfd,err:=syscall.Openat(fd,"stage7-time-key.pk8",syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK,0)
	if err!=nil{return nil,errStage7Time}
	file:=os.NewFile(uintptr(kfd),"stage7-time-key.pk8")
	if file==nil{_ = syscall.Close(kfd);return nil,errStage7Time}
	defer file.Close()
	var st syscall.Stat_t
	if syscall.Fstat(kfd,&st)!=nil || st.Mode&syscall.S_IFMT!=syscall.S_IFREG ||
		st.Mode&07777!=0600 || st.Uid!=ds.Uid || st.Nlink!=1 || st.Size<=0 || st.Size>1024{
		return nil,errStage7Time
	}
	b,err:=io.ReadAll(io.LimitReader(file,1025))
	defer clear(b)
	if err!=nil || int64(len(b))!=st.Size || len(b)>1024{return nil,errStage7Time}
	parsed,err:=x509.ParsePKCS8PrivateKey(b)
	if err!=nil{return nil,errStage7Time}
	key,ok:=parsed.(ed25519.PrivateKey)
	if !ok || len(key)!=ed25519.PrivateKeySize{return nil,errStage7Time}
	return key,nil
}

func matchStage7TimeKey(key ed25519.PrivateKey,expected [32]byte)bool{
	if len(key)!=ed25519.PrivateKeySize || expected==([32]byte{}){return false}
	derived:=ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	return derived.Equal(key) && key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(expected[:]))
}

// One-shot candidate startup material. Key remains private, never
// serialized or printed. Retirement consumes it even on failure.
type stage7TimeStartup struct{
	mu sync.Mutex
	key ed25519.PrivateKey
	config stage7TimeConfig
}

func prepareStage7Time(dir string,c stage7TimeConfig,authority netip.AddrPort,
	deployment [32]byte)(*stage7TimeStartup,error){
	if err:=c.validate(authority,deployment);err!=nil{return nil,err}
	key,err:=readStage7TimeKey(dir)
	if err!=nil{return nil,err}
	if !matchStage7TimeKey(key,c.public){clear(key);return nil,errStage7Time}
	c.forbidden=nil // checked once; no caller-owned slice retained
	return &stage7TimeStartup{key:key,config:c},nil
}

func (s *stage7TimeStartup) take()ed25519.PrivateKey{
	s.mu.Lock()
	defer s.mu.Unlock()
	key:=s.key
	s.key=nil
	return key
}
func (s *stage7TimeStartup) retire(){
	if s!=nil{clear(s.take())}
}

// No caller from main. Owner must prebind the approved listener, build
// the timed Authority with the supplied clock, and cancel/close/join its
// workers. The existing closed-pilot startup gate remains mandatory.
func (s *stage7TimeStartup) run(ctx context.Context,listener *net.TCPListener,
	authority func(context.Context,func()(time.Time,error))(func()error,func(),error))error{
	if listener==nil{if s!=nil{s.retire()};return errStage7Time}
	defer listener.Close()
	if s==nil{return errStage7Time}
	key:=s.take()
	defer clear(key)
	if len(key)!=ed25519.PrivateKeySize || ctx==nil || ctx.Err()!=nil || authority==nil{
		return errStage7Time
	}
	return trustedtime.RunChronyCandidate(ctx,listener,s.config.bind,s.config.upstream,key,s.config.deployment,authority)
}
