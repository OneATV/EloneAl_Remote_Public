//go:build !linux || !closed_pilot_candidate

package main

import "log"

func stage7Entry(args []string){log.Fatal("Stage 7 candidate not compiled")}
