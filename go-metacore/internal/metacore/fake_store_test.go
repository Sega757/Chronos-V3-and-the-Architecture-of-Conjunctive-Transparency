package metacore_test

import (
	"context"
	"strconv"
	"sync"
	"time"

	"metacore/internal/metacore"
	"metacore/internal/store"
)

// fakeStore is an in-memory implementation of metacore.Store for unit tests.
type fakeStore struct {
	mu            sync.Mutex
	agents        map[string]store.Agent // by id
	byDesignation map[string]string      // designation -> id
	memories      []fakeMemory
	tasks         map[string]*fakeTask
	queue         []string // task ids in FIFO order
	nextID        int

	failErr error // when set, every DB-touching method returns it
}

type fakeMemory struct {
	id, agentID, context string
	vector               []float32
	createdAt            time.Time
}

type fakeTask struct {
	row     store.TaskRow
	claimed bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		agents:        map[string]store.Agent{},
		byDesignation: map[string]string{},
		tasks:         map[string]*fakeTask{},
	}
}

func (f *fakeStore) fail(err error) { f.mu.Lock(); f.failErr = err; f.mu.Unlock() }

func (f *fakeStore) check() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failErr
}

func (f *fakeStore) UpsertAgent(_ context.Context, designation, role string, publicKey []byte) (store.Agent, error) {
	if err := f.check(); err != nil {
		return store.Agent{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if id, ok := f.byDesignation[designation]; ok {
		a := f.agents[id]
		a.Role = role
		a.PublicKey = publicKey
		a.Status = "ACTIVE"
		a.LastSync = time.Now()
		f.agents[id] = a
		return a, nil
	}
	id := designation + "-uuid"
	f.byDesignation[designation] = id
	f.agents[id] = store.Agent{ID: id, Designation: designation, Status: "ACTIVE", Role: role, PublicKey: publicKey, LastSync: time.Now()}
	return f.agents[id], nil
}

func (f *fakeStore) GetAgentByID(_ context.Context, id string) (store.Agent, error) {
	if err := f.check(); err != nil {
		return store.Agent{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[id]
	if !ok {
		return store.Agent{}, store.ErrNotFound
	}
	return a, nil
}

func (f *fakeStore) TouchSession(_ context.Context, agentID, _ string, stateHash []byte) error {
	if err := f.check(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[agentID]
	if !ok {
		return store.ErrNotFound
	}
	if stateHash != nil {
		a.StateHash = stateHash
	}
	a.Status = "ACTIVE"
	a.LastSync = time.Now()
	f.agents[agentID] = a
	return nil
}

func (f *fakeStore) InsertMemory(_ context.Context, agentID string, vector []float32, contextText string) (string, error) {
	if err := f.check(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := "mem-" + strconv.Itoa(f.nextID)
	f.memories = append(f.memories, fakeMemory{id: id, agentID: agentID, vector: vector, context: contextText, createdAt: time.Now()})
	return id, nil
}

func (f *fakeStore) SearchMemory(_ context.Context, vector []float32, topK int, agentFilter string, _ int) ([]store.MemoryMatch, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.MemoryMatch
	for _, m := range f.memories {
		if agentFilter != "" && m.agentID != agentFilter {
			continue
		}
		// exact-match oracle: similarity 1 for identical vectors, else distance-based
		sim := similarityOracle(vector, m.vector)
		out = append(out, store.MemoryMatch{MemoryID: m.id, AgentID: m.agentID, Similarity: sim, Context: m.context})
	}
	if len(out) > topK {
		out = out[:topK]
	}
	return out, nil
}

func similarityOracle(a, b []float32) float32 {
	// Cosine similarity on unit vectors: 1 - L2^2/2 (matches store.SearchMemory).
	var sq float64
	for i := range a {
		d := float64(a[i]) - float64(b[i])
		sq += d * d
	}
	sim := 1 - sq/2
	if sim < 0 {
		sim = 0
	}
	if sim > 1 {
		sim = 1
	}
	return float32(sim)
}

func (f *fakeStore) EnqueueTask(_ context.Context, taskURL, method string, headers map[string]string, body []byte, timeoutS int) (string, error) {
	if err := f.check(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := "task-" + strconv.Itoa(f.nextID)
	f.tasks[id] = &fakeTask{row: store.TaskRow{
		ID: id, URL: taskURL, Method: method, Headers: headers, Body: body, Status: "QUEUED", TimeoutS: timeoutS,
	}}
	f.queue = append(f.queue, id)
	return id, nil
}

func (f *fakeStore) ClaimTask(_ context.Context, agentID string, _ int) (*store.TaskRow, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range f.queue {
		t := f.tasks[id]
		if t.row.Status == "QUEUED" {
			t.row.Status = "RUNNING"
			t.row.AgentID = agentID
			t.row.Attempts++
			t.claimed = true
			row := t.row
			return &row, nil
		}
	}
	return nil, store.ErrNoTask
}

func (f *fakeStore) GetTask(_ context.Context, taskID string) (store.TaskRow, error) {
	if err := f.check(); err != nil {
		return store.TaskRow{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tasks[taskID]
	if !ok {
		return store.TaskRow{}, store.ErrNotFound
	}
	return t.row, nil
}

func (f *fakeStore) CompleteTask(_ context.Context, taskID, _ string, httpStatus int, body []byte, errMsg string, maxAttempts int, attempt int) error {
	if err := f.check(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tasks[taskID]
	if !ok || t.row.Status != "RUNNING" {
		return store.ErrStaleClaim
	}
	// Fencing token (FR-6): a report for a previous attempt of the same
	// agent must not overwrite the live execution.
	if attempt > 0 && t.row.Attempts != attempt {
		return store.ErrStaleClaim
	}
	if errMsg == "" {
		t.row.Status = "DONE"
		return nil
	}
	if t.row.Attempts >= maxAttempts {
		t.row.Status = "FAILED"
	} else {
		t.row.Status = "QUEUED"
	}
	return nil
}

// compile-time interface checks
var _ metacore.Store = (*fakeStore)(nil)
