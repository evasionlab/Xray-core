package freedom

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type transferError struct {
	error
	stage string
}

func (e transferError) Unwrap() error      { return e.error }
func (e transferError) RelayStage() string { return e.stage }

func transferFailure(err error, up bool, network net.Network) error {
	if network != net.Network_TCP {
		return err
	}
	stage := "down"
	if up {
		stage = "up"
	}
	if buf.IsWriteError(err) {
		stage += "_write"
	} else if buf.IsReadError(err) {
		stage += "_read"
	} else {
		stage += "_copy"
	}
	return transferError{err, stage}
}
