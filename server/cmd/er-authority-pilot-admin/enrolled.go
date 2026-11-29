//go:build closed_pilot_candidate

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// This policy is supplied by the trusted administrator independently of
// intake, never generated from pending SQL rows or the routing registry.
// No installation ID, DER file or client-side action is needed.
type enrolledDevice struct {
	ID string `json:"id"`
	Leaf string `json:"leaf_sha256"`
	Key string `json:"tls_public_key"`
}

type enrolledPolicy struct {
	Deployment string `json:"deployment"`
	Epoch uint64 `json:"epoch"`
	Operation string `json:"operation"`
	Confirmed bool `json:"independent_inventory_confirmed"`
	Devices []enrolledDevice `json:"devices"`
}

type expectedEnrollment struct {
	id string
	pin,key []byte
}

type enrolledRow struct {
	row
	key []byte
	slot uint8
}

func validateEnrolled(p enrolledPolicy)(verified,[]expectedEnrollment,error){
	var v verified
	if !p.Confirmed || p.Epoch==0 || len(p.Devices)<2 || len(p.Devices)>32 { return v,nil,denied }
	var err error
	v.deployment,err=decode(p.Deployment,32);if err!=nil{return verified{},nil,err}
	v.operation,err=decode(p.Operation,16);if err!=nil{return verified{},nil,err}
	v.epoch,v.revision=p.Epoch,1
	ids,pins,keys:=map[string]bool{},map[string]bool{},map[string]bool{}
	var expected []expectedEnrollment
	for _,d:=range p.Devices{
		pin,err:=decode(d.Leaf,32);if err!=nil{return verified{},nil,err}
		key,err:=decode(d.Key,32);if err!=nil{return verified{},nil,err}
		if !validID(d.ID)||ids[d.ID]||pins[d.Leaf]||keys[d.Key]{return verified{},nil,denied}
		ids[d.ID],pins[d.Leaf],keys[d.Key]=true,true,true
		expected=append(expected,expectedEnrollment{d.ID,pin,key})
	}
	sort.Slice(expected,func(i,j int)bool{return expected[i].id<expected[j].id})
	return v,expected,nil
}

func resolveEnrolled(v verified, expected []expectedEnrollment, rows []enrolledRow)(verified,error){
	if len(expected)<2 || len(rows)!=len(expected) || len(v.devices)!=0{return verified{},denied}
	installations:=map[string]bool{}
	slots:=map[uint8]bool{}
	for i,r:=range rows{
		e:=expected[i]
		if r.id!=e.id || !bytes.Equal(r.leaf,e.pin) || !bytes.Equal(r.key,e.key) ||
			len(r.installation)!=16 || bytes.Equal(r.installation,make([]byte,16)) ||
			installations[string(r.installation)] || r.slot==0 || int(r.slot)>len(rows) || slots[r.slot] ||
			r.generation!=1 || r.state!=0 || r.history!=0 || r.exclusive!=0 {
			return verified{},denied
		}
		installations[string(r.installation)],slots[r.slot]=true,true
		v.devices=append(v.devices,binding{r.id,append([]byte(nil),r.installation...),append([]byte(nil),r.leaf...)})
	}
	return v,nil
}

func activateEnrolled(ctx context.Context, db *sql.DB, v verified, expected []expectedEnrollment, hash [32]byte)error{
	conn,err:=db.Conn(ctx)
	if err!=nil{return denied}
	defer conn.Close()
	var auto,readOnly,flush uint8
	var isolation,mode string
	if conn.QueryRowContext(ctx,"SELECT @@session.autocommit,@@session.transaction_isolation,@@session.transaction_read_only,@@global.innodb_flush_log_at_trx_commit,@@session.sql_mode").Scan(&auto,&isolation,&readOnly,&flush,&mode)!=nil ||
		auto!=1 || readOnly!=0 || flush!=1 || (isolation!="READ-COMMITTED"&&isolation!="REPEATABLE-READ") ||
		(!strings.Contains(","+mode+",",",STRICT_ALL_TABLES,")&&!strings.Contains(","+mode+",",",STRICT_TRANS_TABLES,")){return denied}
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable})
	if err!=nil{return denied}
	defer tx.Rollback()
	// Acquire the identical exclusive gate before resolving pending rows.
	// Intake uses FOR SHARE on this row and cannot race the activation.
	var epoch,revision uint64
	var quarantine uint8
	if tx.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined FROM eloneal_authority.session_meta
		WHERE deployment_id=? FOR UPDATE`,v.deployment).Scan(&epoch,&revision,&quarantine)!=nil ||
		epoch!=v.epoch || revision!=1 || quarantine!=1{return denied}
	var count int
	if tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_enrollment_keys WHERE deployment_id=?`,v.deployment).Scan(&count)!=nil ||
		count!=len(expected){return denied}
	rs,err:=tx.QueryContext(ctx,`SELECT i.routing_id,i.installation_id,i.leaf_sha256,i.generation,i.state,i.history_verified,i.exclusivity_verified,k.tls_public_key,k.slot
		FROM eloneal_authority.session_installations i JOIN eloneal_authority.session_enrollment_keys k
		ON k.installation_id=i.installation_id AND k.deployment_id=i.deployment_id
		WHERE i.deployment_id=? ORDER BY i.routing_id FOR UPDATE OF i FOR SHARE OF k`,v.deployment)
	if err!=nil{return denied}
	var rows []enrolledRow
	for rs.Next(){
		var r enrolledRow
		if len(rows)>=32 || rs.Scan(&r.id,&r.installation,&r.leaf,&r.generation,&r.state,&r.history,&r.exclusive,&r.key,&r.slot)!=nil{
			rs.Close();return denied
		}
		rows=append(rows,r)
	}
	if rs.Err()!=nil||rs.Close()!=nil{return denied}
	v,err=resolveEnrolled(v,expected,rows)
	if err!=nil{return err}
	// Bind the audit hash to the independent policy AND exact resolved
	// authority-allocated IDs, not just the externally known pins.
	// Fixed-width bytes: policy hash, then sorted ID(9), installation(16),
	// pin(32), key(32), slot(1) for each member.
	h:=sha256.New()
	h.Write([]byte("EloneAlRemote/activate-enrolled/1\x00"))
	h.Write(hash[:])
	for i,r:=range rows{
		h.Write([]byte(r.id))
		h.Write(v.devices[i].installation)
		h.Write(r.leaf)
		h.Write(r.key)
		h.Write([]byte{r.slot})
	}
	var audit [32]byte
	copy(audit[:],h.Sum(nil))
	// Rechecks all installation rows (including any missing join), empty
	// audit/request history, exact generation, and commits atomically.
	return applyTransaction(ctx,tx,v,"activate",audit)
}

func runEnrolled(b []byte)error{
	var p enrolledPolicy
	d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
	if d.Decode(&p)!=nil||d.Decode(new(any))!=io.EOF{return denied}
	v,expected,err:=validateEnrolled(p)
	if err!=nil{return err}
	dsn:=os.Getenv("ELONEAL_CLOSED_PILOT_ADMIN_DSN")
	cfg,err:=mysql.ParseDSN(dsn)
	if err!=nil||cfg.User==""||cfg.DBName!="eloneal_authority"||cfg.MultiStatements||cfg.AllowAllFiles||
		cfg.InterpolateParams||cfg.AllowCleartextPasswords||len(cfg.Params)!=0{return denied}
	db,err:=sql.Open("mysql",dsn)
	if err!=nil{return denied}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	return activateEnrolled(ctx,db,v,expected,sha256.Sum256(b))
}

