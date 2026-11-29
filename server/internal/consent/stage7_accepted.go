//go:build stage7_adapter_candidate

package consent

// AcceptedPair returns the exact current diagnostic request for two
// original authenticated connection instances in requester/target order.
// The routing owner still checks profile, registration and freshness
// under its existing lock; this is not a permission or a new registry.
func (e *Engine) AcceptedPair(id string, from, to *Connection) (Request, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sweep(e.now())
	r := e.requests[id]
	if r == nil || r.request.State != Accepted || from == to ||
		r.from != from || r.to != to || !e.current(from) || !e.current(to) {
		return Request{}, ErrRequest
	}
	return r.request, nil
}

// AcceptedRequest resolves only the current accepted request, never an
// unrelated online device. The caller must verify the original handles.
func (e *Engine) AcceptedRequest(id string)(Request,error){
    e.mu.Lock()
    defer e.mu.Unlock()
    e.sweep(e.now())
    r:=e.requests[id]
    if r==nil || r.request.State!=Accepted || !e.current(r.from) || !e.current(r.to){return Request{},ErrRequest}
    return r.request,nil
}
