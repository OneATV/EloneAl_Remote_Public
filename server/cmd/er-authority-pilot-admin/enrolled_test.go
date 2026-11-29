//go:build closed_pilot_candidate

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEnrolledPolicyResolution(t *testing.T){
	p:=enrolledPolicy{Deployment:strings.Repeat("01",32),Epoch:1,Operation:strings.Repeat("02",16),Confirmed:true,
		Devices:[]enrolledDevice{{"987654321",strings.Repeat("04",32),strings.Repeat("06",32)},{"123456789",strings.Repeat("03",32),strings.Repeat("05",32)}}}
	v,expected,err:=validateEnrolled(p)
	if err!=nil{t.Fatal(err)}
	rows:=[]enrolledRow{
		{row:row{"123456789",bytes.Repeat([]byte{7},16),expected[0].pin,1,0,0,0},key:expected[0].key,slot:2},
		{row:row{"987654321",bytes.Repeat([]byte{8},16),expected[1].pin,1,0,0,0},key:expected[1].key,slot:1},
	}
	got,err:=resolveEnrolled(v,expected,rows)
	if err!=nil||!exactInitial(got,[]row{rows[0].row,rows[1].row}){t.Fatal("exact enrolled cohort refused")}
	for _,tc:=range []struct{name string;change func([]enrolledRow)[]enrolledRow}{
		{"missing",func(r []enrolledRow)[]enrolledRow{return r[:1]}},
		{"extra",func(r []enrolledRow)[]enrolledRow{return append(r,r[0])}},
		{"wrong pin",func(r []enrolledRow)[]enrolledRow{r[0].leaf=bytes.Repeat([]byte{9},32);return r}},
		{"wrong key",func(r []enrolledRow)[]enrolledRow{r[0].key=bytes.Repeat([]byte{9},32);return r}},
		{"changed ID",func(r []enrolledRow)[]enrolledRow{r[0].id="111111111";return r}},
		{"already eligible",func(r []enrolledRow)[]enrolledRow{r[0].state=1;return r}},
		{"changed generation",func(r []enrolledRow)[]enrolledRow{r[0].generation=2;return r}},
		{"duplicate slot",func(r []enrolledRow)[]enrolledRow{r[0].slot=r[1].slot;return r}},
		{"duplicate installation",func(r []enrolledRow)[]enrolledRow{r[0].installation=r[1].installation;return r}},
	}{
		t.Run(tc.name,func(t *testing.T){
			copyRows:=append([]enrolledRow(nil),rows...)
			if _,err:=resolveEnrolled(v,expected,tc.change(copyRows));err==nil{t.Fatal("unexpected acceptance")}
		})
	}
	p.Confirmed=false
	if _,_,err:=validateEnrolled(p);err==nil{t.Fatal("unconfirmed policy")}
	p.Confirmed=true;p.Devices[1].Key=p.Devices[0].Key
	if _,_,err:=validateEnrolled(p);err==nil{t.Fatal("duplicate key policy")}
}
