//go:build go1.25 && !go1.26

package handshake

import (
	"crypto/tls"
	"errors"
)

const quicErrorEvent tls.QUICEventKind = -1

func extractQUICEventError(ev tls.QUICEvent) error {
	if len(ev.Data) == 0 {
		return nil
	}
	return errors.New(string(ev.Data))
}

func newQUICErrorEvent(err error) tls.QUICEvent {
	var data []byte
	if err != nil {
		msg := err.Error()
		if msg == "" {
			msg = "quic: TLS handshake error"
		}
		data = []byte(msg)
	}
	return tls.QUICEvent{
		Kind: quicErrorEvent,
		Data: data,
	}
}
