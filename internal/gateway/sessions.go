package gateway

import (
	"errors"
	"sync"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

// unconfirmedTimeout is how long a session may exist without carrying a valid frame.
// It keeps handshakes that are never followed up from holding a slot for long.
const unconfirmedTimeout = 30 * time.Second

var errSessionCapacity = errors.New("gateway: session capacity reached")

// session is one PQ Double Ratchet session with a client.
//
// A qrypton session handle is stateful and frames must be processed in order, so mu
// is held for a whole request/response exchange. Lock order: mu before the store's.
type session struct {
	mu        sync.Mutex
	id        string
	rawID     []byte
	client    *caller
	ratchet   *qrypton.Session
	responses int
	closed    bool

	// Guarded by sessionStore.mu.
	lastUsed  time.Time
	confirmed bool
}

// close wipes the session keys. It waits for an exchange in progress to finish.
func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		s.ratchet.Close()
	}
}

type sessionStore struct {
	mu           sync.Mutex
	sessions     map[string]*session
	perClient    map[string]int
	max          int
	maxPerClient int
	idle         time.Duration
}

func newSessionStore(max, maxPerClient int, idle time.Duration) *sessionStore {
	return &sessionStore{
		sessions:     make(map[string]*session),
		perClient:    make(map[string]int),
		max:          max,
		maxPerClient: maxPerClient,
		idle:         idle,
	}
}

// add registers a new session. When a limit is reached it first drops expired
// sessions; the ones it returns must be closed by the caller.
func (st *sessionStore) add(s *session, now time.Time) (expired []*session, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.sessions) >= st.max || st.perClient[s.client.id] >= st.maxPerClient {
		expired = st.expireLocked(now)
	}
	if len(st.sessions) >= st.max || st.perClient[s.client.id] >= st.maxPerClient {
		return expired, errSessionCapacity
	}
	if _, exists := st.sessions[s.id]; exists {
		return expired, errSessionCapacity
	}
	s.lastUsed = now
	st.sessions[s.id] = s
	st.perClient[s.client.id]++
	return expired, nil
}

func (st *sessionStore) get(id string) *session {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.sessions[id]
}

// touch records that the session carried a valid frame.
func (st *sessionStore) touch(s *session, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s.lastUsed = now
	s.confirmed = true
}

// remove forgets the session. The caller closes it.
func (st *sessionStore) remove(s *session) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.removeLocked(s)
}

func (st *sessionStore) removeLocked(s *session) {
	if st.sessions[s.id] != s {
		return
	}
	delete(st.sessions, s.id)
	if st.perClient[s.client.id]--; st.perClient[s.client.id] <= 0 {
		delete(st.perClient, s.client.id)
	}
}

// expire forgets idle sessions and returns them for the caller to close.
func (st *sessionStore) expire(now time.Time) []*session {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.expireLocked(now)
}

func (st *sessionStore) expireLocked(now time.Time) []*session {
	var expired []*session
	for _, s := range st.sessions {
		limit := st.idle
		if !s.confirmed && unconfirmedTimeout < limit {
			limit = unconfirmedTimeout
		}
		if now.Sub(s.lastUsed) >= limit {
			expired = append(expired, s)
		}
	}
	for _, s := range expired {
		st.removeLocked(s)
	}
	return expired
}

// drain forgets every session and returns them for the caller to close.
func (st *sessionStore) drain() []*session {
	st.mu.Lock()
	defer st.mu.Unlock()
	all := make([]*session, 0, len(st.sessions))
	for _, s := range st.sessions {
		all = append(all, s)
	}
	st.sessions = make(map[string]*session)
	st.perClient = make(map[string]int)
	return all
}

func (st *sessionStore) count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.sessions)
}
