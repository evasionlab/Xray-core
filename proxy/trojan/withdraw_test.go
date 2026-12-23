package trojan

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

func TestWithdrawalAndRevocationHaveDistinctLifetimes(t *testing.T) {
	ctx, closeInbound := context.WithCancel(t.Context())
	defer closeInbound()
	s := &Server{validator: NewValidator(ctx)}
	grant := func(email string) *MemoryAccount {
		t.Helper()
		account, err := (&Account{Password: "test-" + email}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddUser(ctx, &protocol.MemoryUser{Email: email, Account: account}); err != nil {
			t.Fatal(err)
		}
		return account.(*MemoryAccount)
	}
	retired, revoked := grant("retired"), grant("revoked")
	if err := s.WithdrawUser(ctx, "Retired"); err != nil {
		t.Fatal(err)
	}
	if s.GetUser(ctx, "retired") != nil || s.validator.Get(hexString(retired.Key)) != nil || s.GetUsersCount(ctx) != 1 {
		t.Fatal("withdrawal left a grant in the validator")
	}
	if err := s.RemoveUser(ctx, "revoked"); err != nil {
		t.Fatal(err)
	}
	if revoked.Ctx.Err() == nil || retired.Ctx.Err() != nil {
		t.Fatal("only ordinary removal must cancel the session immediately")
	}
	closeInbound()
	if retired.Ctx.Err() == nil {
		t.Fatal("inbound shutdown did not release a withdrawn account")
	}
}
