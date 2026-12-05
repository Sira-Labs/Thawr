package relay

import (
	"context"
	"sync"
)

// RemoteVisibility is the Visibility of a standalone relay node (spec
// 016). A relay node has no policy and no registry: for every session
// it admitted, the server sent the keys that device may exchange
// packets with, and sends the set again whenever it changes. A frame is
// forwarded when its destination is in the sender's set, and that is
// all a relay node knows about who may talk to whom.
//
// A key without a set sees nobody, so a session that was revoked, or
// one the server never vouched for, forwards nothing.
type RemoteVisibility struct {
	mu   sync.RWMutex
	sets map[Key]map[Key]struct{}
}

// NewRemoteVisibility returns a table that lets nobody see anybody.
func NewRemoteVisibility() *RemoteVisibility {
	return &RemoteVisibility{sets: map[Key]map[Key]struct{}{}}
}

// Set replaces the keys key may send to: on admission and on every
// visibility update from the server.
func (v *RemoteVisibility) Set(key Key, visible []Key) {
	set := make(map[Key]struct{}, len(visible))
	for _, k := range visible {
		set[k] = struct{}{}
	}
	v.mu.Lock()
	v.sets[key] = set
	v.mu.Unlock()
}

// Drop forgets key: its session ended or the server revoked it.
func (v *RemoteVisibility) Drop(key Key) {
	v.mu.Lock()
	delete(v.sets, key)
	v.mu.Unlock()
}

// Clear forgets every key: the server has been away for longer than
// the relay node keeps vouching for what it last heard.
func (v *RemoteVisibility) Clear() {
	v.mu.Lock()
	v.sets = map[Key]map[Key]struct{}{}
	v.mu.Unlock()
}

// Known reports whether the server sent a set for key that still
// stands.
func (v *RemoteVisibility) Known(key Key) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	_, ok := v.sets[key]
	return ok
}

// Visible implements Visibility: dst is among the keys the server said
// src may reach. It never fails; there is nothing to look up.
func (v *RemoteVisibility) Visible(_ context.Context, src, dst Key) (bool, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	_, ok := v.sets[src][dst]
	return ok, nil
}
