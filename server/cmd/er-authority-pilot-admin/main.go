//go:build closed_pilot_candidate

// Trusted administrator CLI for the first closed pilot only. No HTTP API.
// Actual execution requires independent review and explicit admission.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"time"

	"github.com/go-sql-driver/mysql"
)

type device struct {
	ID string `json:"id"`
	Installation string `json:"installation"`
	Leaf string `json:"leaf_sha256"`
}
type manifest struct {
	Deployment string `json:"deployment"`
	Epoch uint64 `json:"epoch"`
	Revision uint64 `json:"revision"`
	Operation string `json:"operation"`
	Confirmed bool `json:"independent_inventory_confirmed"`
	Devices []device `json:"devices"`
}
type binding struct {
	id string
	installation,leaf []byte
}
type verified struct {
	deployment,operation []byte
	epoch,revision uint64
	devices []binding
}
var denied=errors.New("pilot administration denied; no automatic retry")

func decode(s string,n int)([]byte,error){
	b,err:=hex.DecodeString(s)
	if err!=nil || len(b)!=n || hex.EncodeToString(b)!=s || bytes.Equal(b,make([]byte,n)) {
		return nil,denied
	}
	return b,nil
}
func validID(s string)bool{
	if len(s)!=9 || s[0]=='0' {return false}
	for _,b:=range []byte(s){if b<'0'||b>'9'{return false}}
	return true
}
func validate(m manifest, action string)(verified,error){
	var v verified
	if action!="activate" && action!="quarantine" {return v,denied}
	if m.Epoch==0 || m.Revision==0 || m.Revision==math.MaxUint64 {return v,denied}
	var err error
	v.deployment,err=decode(m.Deployment,32);if err!=nil{return verified{},err}
	v.operation,err=decode(m.Operation,16);if err!=nil{return verified{},err}
	v.epoch,v.revision=m.Epoch,m.Revision
	if action=="quarantine" {
		if len(m.Devices)!=0 {return verified{},denied}
		return v,nil
	}
	// Initial activation only. No recovery, reactivation or replacement.
	if !m.Confirmed || m.Revision!=1 || len(m.Devices)<2 || len(m.Devices)>32 {return verified{},denied}
	ids,installations,leaves:=map[string]bool{},map[string]bool{},map[string]bool{}
	for _,d:=range m.Devices{
		i,err:=decode(d.Installation,16);if err!=nil{return verified{},err}
		l,err:=decode(d.Leaf,32);if err!=nil{return verified{},err}
		if !validID(d.ID)||ids[d.ID]||installations[d.Installation]||leaves[d.Leaf]{return verified{},denied}
		ids[d.ID],installations[d.Installation],leaves[d.Leaf]=true,true,true
		v.devices=append(v.devices,binding{d.ID,i,l})
	}
	sort.Slice(v.devices,func(i,j int)bool{return v.devices[i].id<v.devices[j].id})
	return v,nil
}

type row struct {
	id string
	installation,leaf []byte
	generation uint64
	state,history,exclusive uint8
}
func exactInitial(v verified, rows []row)bool{
	if len(rows)!=len(v.devices){return false}
	for i,r:=range rows{
		b:=v.devices[i]
		if r.id!=b.id||!bytes.Equal(r.installation,b.installation)||!bytes.Equal(r.leaf,b.leaf)||
			r.generation!=1||r.state!=0||r.history!=0||r.exclusive!=0{return false}
	}
	return true
}
func one(r sql.Result,err error)error{
	if err!=nil{return denied}
	n,err:=r.RowsAffected();if err!=nil||n!=1{return denied}
	return nil
}

// Initial activation is a single transaction with exact inventory, meta
// revision and epoch. Admin must keep the service stopped before activation
// and must establish custody/history independently of the manifest.
// Quarantine only closes eligibility and increments policy revision; never
// resets rows or claims. No U restoration is implemented.
func apply(ctx context.Context,db *sql.DB,v verified, action string, hash [32]byte)error{
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable})
	if err!=nil{return denied}
	defer tx.Rollback()
	return applyTransaction(ctx,tx,v,action,hash)
}

// Caller owns the transaction and rollback. The same transaction resolves
// the automatic intake binding and applies the exact reviewed activation.
func applyTransaction(ctx context.Context,tx *sql.Tx,v verified,action string,hash [32]byte)error{
	var epoch,revision uint64
	var err error
	var quarantine uint8
	err=tx.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined FROM eloneal_authority.session_meta
		WHERE deployment_id=? FOR UPDATE`,v.deployment).Scan(&epoch,&revision,&quarantine)
	if err!=nil||epoch!=v.epoch||revision!=v.revision||quarantine>1{return denied}
	kind:=2
	nextQ:=1
	if action=="activate" {
		kind,nextQ=1,0
		if quarantine!=1||revision!=1{return denied}
		var count uint64
		if err:=tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_policy_audit WHERE deployment_id=?`,v.deployment).Scan(&count);err!=nil||count!=0{return denied}
		if err:=tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_requests WHERE deployment_id=?`,v.deployment).Scan(&count);err!=nil||count!=0{return denied}
		rs,err:=tx.QueryContext(ctx,`SELECT routing_id,installation_id,leaf_sha256,generation,state,history_verified,exclusivity_verified
			FROM eloneal_authority.session_installations WHERE deployment_id=? ORDER BY routing_id FOR UPDATE`,v.deployment)
		if err!=nil{return denied}
		var rows []row
		for rs.Next(){
			var r row
			if len(rows)>=32||rs.Scan(&r.id,&r.installation,&r.leaf,&r.generation,&r.state,&r.history,&r.exclusive)!=nil{
				rs.Close();return denied
			}
			rows=append(rows,r)
		}
		if rs.Err()!=nil||rs.Close()!=nil||!exactInitial(v,rows){return denied}
		for _,b:=range v.devices{
			if err:=one(tx.ExecContext(ctx,`UPDATE eloneal_authority.session_installations SET generation=2,state=1,history_verified=1,exclusivity_verified=1
				WHERE deployment_id=? AND installation_id=? AND routing_id=? AND leaf_sha256=? AND generation=1 AND state=0 AND history_verified=0 AND exclusivity_verified=0`,
				v.deployment,b.installation,b.id,b.leaf));err!=nil{return err}
		}
	}
	if err:=one(tx.ExecContext(ctx,`INSERT INTO eloneal_authority.session_policy_audit
		(deployment_id,operation_id,epoch,old_revision,new_revision,operation_kind,manifest_sha256) VALUES (?,?,?,?,?,?,?)`,
		v.deployment,v.operation,epoch,revision,revision+1,kind,hash[:]));err!=nil{return err}
	if err:=one(tx.ExecContext(ctx,`UPDATE eloneal_authority.session_meta SET policy_revision=?,quarantined=? WHERE deployment_id=? AND epoch=? AND policy_revision=? AND quarantined=?`,
		revision+1,nextQ,v.deployment,epoch,revision,quarantine));err!=nil{return err}
	if ctx.Err()!=nil{return denied}
	if err:=tx.Commit();err!=nil{
		return errors.New("commit outcome uncertain: keep authority stopped/quarantined and reconcile independently; do not retry")
	}
	return nil
}

func run(path,action string)error{
	f,err:=os.Open(path);if err!=nil{return denied};defer f.Close()
	st,err:=f.Stat();if err!=nil||!st.Mode().IsRegular(){return denied}
	b,err:=io.ReadAll(io.LimitReader(f,65537));if err!=nil||len(b)>65536{return denied}
	if action=="activate-enrolled" {
		return runEnrolled(b)
	}
	var m manifest
	d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
	if d.Decode(&m)!=nil||d.Decode(new(any))!=io.EOF{return denied}
	v,err:=validate(m,action);if err!=nil{return err}
	dsn:=os.Getenv("ELONEAL_CLOSED_PILOT_ADMIN_DSN")
	cfg,err:=mysql.ParseDSN(dsn)
	if err!=nil||cfg.User==""||cfg.DBName!="eloneal_authority"||cfg.MultiStatements||cfg.AllowAllFiles||cfg.InterpolateParams||cfg.AllowCleartextPasswords{return denied}
	db,err:=sql.Open("mysql",dsn);if err!=nil{return denied};defer db.Close()
	db.SetMaxOpenConns(1)
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
	return apply(ctx,db,v,action,sha256.Sum256(b))
}
func main(){
	action:=flag.String("action","","activate, activate-enrolled or quarantine")
	path:=flag.String("manifest","","reviewed exact administrative manifest")
	admitted:=flag.Bool("confirm-reviewed-closed-pilot",false,"explicit administrative execution confirmation")
	flag.Parse()
	if !*admitted||*path==""{fmt.Fprintln(os.Stderr,"explicit review and manifest required");os.Exit(2)}
	if err:=run(*path,*action);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
	fmt.Println("Administrative transaction acknowledged; no service started.")
}
