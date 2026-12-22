package trojan

import "context"

// WithdrawUser removes both admission indexes while leaving existing sessions
// owned by the inbound. Use only for a bounded, fixed set of grants whose
// accounting tail ends at inbound shutdown. Closing the inbound cancels its
// remaining account contexts. Normal revocation must use RemoveUser.
func (s *Server) WithdrawUser(_ context.Context, email string) error {
	_, err := s.validator.withdraw(email)
	return err
}
