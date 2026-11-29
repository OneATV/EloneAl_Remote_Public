//go:build stage7_adapter_candidate

package presence

// ConsumeProbeSequence advances the same authenticated link sequence
// without extending the last heartbeat. Attach is not a heartbeat.
func (s *Session) ConsumeProbeSequence(seq uint64) bool {
	return s.consume(seq,false)
}
