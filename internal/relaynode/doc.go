// Package relaynode composes the standalone relay of spec 016, as
// internal/server composes the server: the state directory of a relay
// node, its registration with a one-time relay token, and the control
// link to the server that answers tickets, carries what admitted
// devices may reach and decides how long sessions outlive the server.
//
// A relay node is not a peer. It holds its relay secret, a TLS key for
// its own listener and nothing else: no node secret, no WireGuard key,
// no policy.
package relaynode
