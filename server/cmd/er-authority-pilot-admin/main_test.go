//go:build closed_pilot_candidate

package main

import (
	"strings"
	"testing"
)
func TestInitialActivationValidation(t *testing.T){
	m:=manifest{Deployment:strings.Repeat("01",32),Epoch:1,Revision:1,Operation:strings.Repeat("02",16),Confirmed:true,
		Devices:[]device{{"987654321",strings.Repeat("03",16),strings.Repeat("04",32)},{"123456789",strings.Repeat("05",16),strings.Repeat("06",32)}}}
	v,err:=validate(m,"activate");if err!=nil{t.Fatal(err)}
	rows:=[]row{{v.devices[0].id,v.devices[0].installation,v.devices[0].leaf,1,0,0,0},{v.devices[1].id,v.devices[1].installation,v.devices[1].leaf,1,0,0,0}}
	if !exactInitial(v,rows){t.Fatal("exact initial cohort refused")}
	rows[0].state=1
	if exactInitial(v,rows){t.Fatal("already eligible accepted")}
	rows[0].state=0;rows[0].generation=2
	if exactInitial(v,rows){t.Fatal("changed generation accepted")}
	if exactInitial(v,rows[:1]){t.Fatal("missing installation accepted")}
	m.Confirmed=false
	if _,err:=validate(m,"activate");err==nil{t.Fatal("unverified activation")}
	m.Confirmed=true;m.Revision=2
	if _,err:=validate(m,"activate");err==nil{t.Fatal("reactivation")}
	m.Devices=nil
	if _,err:=validate(m,"quarantine");err!=nil{t.Fatal(err)}
}
