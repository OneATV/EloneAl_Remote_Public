// Command er-selfhost-policy initializes independent Authority policy
// for a NEW installation in the existing attended product mode.
//
// It does not create certificates, import devices, edit routing state or
// alter an existing deployment. No positive policy is inferred from relay
// registrations. The administrator explicitly chooses the attended model:
// current endpoint certificates + server pin checks + session permission
// and local consent. This model does not prove anti-cloning/exclusive custody.
package main

import (
 "bytes"
 "context"
 "crypto/rand"
 "crypto/sha256"
 "database/sql"
 "encoding/base64"
 "encoding/binary"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "time"

 "github.com/go-sql-driver/mysql"
)

const dsnEnv = "ELONEAL_SELFHOST_ADMIN_DSN"

type trust struct {
 RelayOrigin string `json:"relay_origin"`
 AuthorityOrigin string `json:"authority_origin"`
 AuthorityHTTPSRoot string `json:"authority_https_root"`
 EndpointCA string `json:"endpoint_ca"`
 DeploymentID string `json:"deployment_id"`
}

func deployment(path string) ([32]byte, error) {
 var id [32]byte
 if !filepath.IsAbs(path) {
  return id, errors.New("absolute protected deployment file path required")
 }
 st, err := os.Lstat(path)
 if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 1 || st.Size() > 65536 {
  return id, errors.New("deployment file must be regular, protected (0600) and <=64 KiB")
 }
 f, err := os.Open(path)
 if err != nil { return id, err }
 defer f.Close()
 data, err := io.ReadAll(io.LimitReader(f,65537))
 if err != nil { return id, err }
 var cfg trust
 d := json.NewDecoder(bytes.NewReader(data))
 d.DisallowUnknownFields()
 if d.Decode(&cfg)!=nil || d.Decode(new(any))!=io.EOF {
  return id, errors.New("invalid trust descriptor")
 }
 raw, err := base64.RawURLEncoding.DecodeString(cfg.DeploymentID)
 if err != nil || len(raw)!=32 || base64.RawURLEncoding.EncodeToString(raw)!=cfg.DeploymentID {
  return id, errors.New("invalid deployment identity")
 }
 copy(id[:],raw)
 if id == ([32]byte{}) { return id, errors.New("zero deployment identity") }
 return id,nil
}

func openAdmin() (*sql.DB,error) {
 dsn:=os.Getenv(dsnEnv)
 if dsn=="" { return nil,errors.New(dsnEnv+" is required") }
 cfg,err:=mysql.ParseDSN(dsn)
 if err!=nil || cfg.User=="" || cfg.DBName!="eloneal_authority" ||
  cfg.MultiStatements || cfg.AllowAllFiles || cfg.AllowCleartextPasswords ||
  cfg.InterpolateParams || len(cfg.Params)!=0 {
  return nil,errors.New("invalid Authority administrator DSN")
 }
 db,err:=sql.Open("mysql",dsn)
 if err!=nil{return nil,errors.New("cannot create Authority DB connection")}
 db.SetMaxOpenConns(1)
 db.SetMaxIdleConns(1)
 db.SetConnMaxLifetime(3*time.Minute)
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
 defer cancel()
 if err=db.PingContext(ctx);err!=nil{
  db.Close()
  return nil,errors.New("Authority database is unavailable")
 }
 return db,nil
}

// Initial policy is not a transition from another policy: a brand new,
// empty installation selects attended mode once. This does not claim
// independently verified unmanaged installation status. Positive session
// permission remains contingent on certificate/pin checks and consent.
func initAttended(ctx context.Context,db *sql.DB,id [32]byte,epoch uint64)error{
 tx,err:=db.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable})
 if err!=nil{return err}
 defer tx.Rollback()
 // Explicit emptiness checks ensure installer never takes ownership
 // of a running Authority or a partially initialized policy.
 for _,table:=range []string{
  "session_meta","session_installations","session_enrollment_keys",
  "session_requests","session_policy_audit",
 } {
  var n int64
  if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM "+table).Scan(&n);err!=nil {
   return fmt.Errorf("Authority table %s missing/unreadable: %w",table,err)
  }
  if n!=0 {return fmt.Errorf("Authority table %s is not empty; refusing bootstrap",table)}
 }
 r,err:=tx.ExecContext(ctx,`INSERT INTO session_meta
  (deployment_id,epoch,policy_revision,quarantined) VALUES (?,?,1,0)`,
  id[:],epoch)
 if err!=nil {return fmt.Errorf("initial Authority metadata: %w",err)}
 if n,e:=r.RowsAffected();e!=nil||n!=1{return errors.New("unexpected Authority insert result")}
 if ctx.Err()!=nil{return ctx.Err()}
 return tx.Commit()
}

func status(ctx context.Context,db *sql.DB,id [32]byte)error{
 var epoch,rev uint64
 var quarantined uint8
 err:=db.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined
  FROM session_meta WHERE deployment_id=?`,id[:]).Scan(&epoch,&rev,&quarantined)
 if err!=nil{return err}
 fmt.Printf("deployment=%x epoch=%d revision=%d quarantined=%t\n",
  id[:],epoch,rev,quarantined==1)
 return nil
}

// Fail-closed administrative suspension. Never deletes grants, resets
// history or re-enables a previously quarantined installation.
func quarantine(ctx context.Context,db *sql.DB,id [32]byte,epoch uint64)error{
 tx,err:=db.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable})
 if err!=nil{return err}
 defer tx.Rollback()
 var currentEpoch,rev uint64
 var quarantined uint8
 if err=tx.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined
  FROM session_meta WHERE deployment_id=? FOR UPDATE`,id[:]).
  Scan(&currentEpoch,&rev,&quarantined);err!=nil{return err}
 if currentEpoch!=epoch || quarantined!=0 || rev==0 || rev==^uint64(0) {
  return errors.New("policy cannot be quarantined from this state")
 }
 var operation [16]byte
 if _,err=rand.Read(operation[:]);err!=nil{return err}
 if operation==([16]byte{}){return errors.New("zero operation id")}
 var stamp [48]byte
 copy(stamp[:32],id[:])
 binary.BigEndian.PutUint64(stamp[32:40],epoch)
 binary.BigEndian.PutUint64(stamp[40:48],rev+1)
 digest:=sha256.Sum256(append([]byte("EloneAlRemote/selfhost-quarantine/1\x00"),stamp[:]...))
 r,err:=tx.ExecContext(ctx,`INSERT INTO session_policy_audit
  (deployment_id,operation_id,epoch,old_revision,new_revision,operation_kind,manifest_sha256)
  VALUES (?,?,?,?,?,2,?)`,id[:],operation[:],epoch,rev,rev+1,digest[:])
 if err!=nil{return err}
 if n,e:=r.RowsAffected();e!=nil||n!=1{return errors.New("unexpected audit insert result")}
 r,err=tx.ExecContext(ctx,`UPDATE session_meta SET policy_revision=?, quarantined=1
  WHERE deployment_id=? AND epoch=? AND policy_revision=? AND quarantined=0`,
  rev+1,id[:],epoch,rev)
 if err!=nil{return err}
 if n,e:=r.RowsAffected();e!=nil||n!=1{return errors.New("unexpected quarantine update result")}
 if ctx.Err()!=nil{return ctx.Err()}
 return tx.Commit()
}

func run()error {
 action:=flag.String("action","","init-attended | status | quarantine")
 file:=flag.String("deployment-file","","absolute path to protected trusted-deployment.json")
 epoch:=flag.Uint64("epoch",1,"initial/trusted Authority epoch (new installation defaults to 1)")
 confirm:=flag.Bool("confirm-attended",false,"explicitly select attended authorization for NEW deployment")
 flag.Parse()
 if flag.NArg()!=0 || *file=="" || *epoch==0 {return errors.New("action, deployment-file, and nonzero epoch required")}
 if *action!="init-attended" && *action!="status" && *action!="quarantine"{
  return errors.New("unsupported action")
 }
 if *action=="init-attended" && !*confirm {
  return errors.New("init-attended requires -confirm-attended")
 }
 id,err:=deployment(*file)
 if err!=nil{return err}
 db,err:=openAdmin()
 if err!=nil{return err}
 defer db.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 switch *action{
 case "init-attended":
  err=initAttended(ctx,db,id,*epoch)
  if err==nil{fmt.Println("NEW attended Authority policy initialized; no services started")}
 case "status":
  err=status(ctx,db,id)
 case "quarantine":
  err=quarantine(ctx,db,id,*epoch)
  if err==nil{fmt.Println("Authority policy quarantined; no services restarted")}
 }
 if err!=nil{return fmt.Errorf("%s refused: %w",*action,err)}
 return nil
}

func main(){
 if err:=run();err!=nil{
  fmt.Fprintln(os.Stderr,err)
  os.Exit(1)
 }
}
