// Package events defines the event broadcaster interface, so that publishers need not import
// pkg/websocket.
package events

// Broadcaster publishes events. Implementations must be safe for concurrent use and must drop an
// event rather than block the caller.
type Broadcaster interface {
	BroadcastEvent(eventType string, payload any)
}
