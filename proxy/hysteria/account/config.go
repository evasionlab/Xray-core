package account

import (
	"context"
	"errors"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

func (a *Account) AsAccount() (protocol.Account, error) {
	var VR net.Port
	if id, err := uuid.Parse(a.Auth); err == nil {
		VR = net.PortFromBytes(id[6:8])
	}
	return &MemoryAccount{
		Auth: a.Auth,
		VR:   VR,
	}, nil
}

type MemoryAccount struct {
	Auth string
	VR   net.Port

	Ctx    context.Context
	Cancel context.CancelFunc
}

func (a *MemoryAccount) IsCurrent() bool {
	return a != nil && a.Ctx != nil && a.Ctx.Err() == nil
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.Auth == b.Auth
	}
	return false
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Auth: a.Auth,
	}
}

type session struct{ stop func() }

type Validator struct {
	byEmail utils.TypedSyncMap[string, *protocol.MemoryUser]
	// Each enrollment has its own cancellation context, including route copies.
	sessions map[context.Context]map[*session]struct{} // protected by mu
	ctx      context.Context
	users    utils.TypedSyncMap[string, *protocol.MemoryUser]
	ids      utils.TypedSyncMap[uuid.UUID, *protocol.MemoryUser]
	mu       sync.Mutex
}

func NewValidator(ctx context.Context) *Validator {
	return &Validator{ctx: ctx, sessions: make(map[context.Context]map[*session]struct{})}
}

func (v *Validator) Add(user *protocol.MemoryUser) error {
	if user == nil {
		return errors.New("missing hysteria user")
	}
	creds, ok := user.Account.(*MemoryAccount)
	if !ok || creds == nil || creds.Auth == "" {
		return errors.New("missing hysteria credential")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if user.Email != "" && v.GetByEmail(user.Email) != nil {
		return errors.New("duplicate hysteria user")
	}
	if v.Get(creds.Auth) != nil {
		return errors.New("duplicate hysteria credential")
	}
	// A caller can re-use the same input after revocation. Never replace
	// the cancellation context on a previously admitted stream.
	stored, a := *user, *creds
	stored.Account = &a
	a.Ctx, a.Cancel = context.WithCancel(v.ctx)
	if stored.Email != "" {
		v.byEmail.Store(stored.Email, &stored)
	}
	v.users.Store(a.Auth, &stored)
	if id, err := uuid.Parse(a.Auth); err == nil {
		id[6] = 0
		id[7] = 0
		v.ids.Store(id, &stored)
	}
	return nil
}

// Attach registers the QUIC connection under the same lock as deletion.
func (v *Validator) Attach(auth string, stop func()) (*protocol.MemoryUser, func()) {
	if stop == nil {
		return nil, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	user := v.Get(auth)
	if user == nil || !user.Account.(*MemoryAccount).IsCurrent() {
		return nil, nil
	}
	ctx := user.Account.(*MemoryAccount).Ctx
	if v.sessions[ctx] == nil {
		v.sessions[ctx] = make(map[*session]struct{})
	}
	item := &session{stop: stop}
	v.sessions[ctx][item] = struct{}{}
	return user, func() {
		v.mu.Lock()
		delete(v.sessions[ctx], item)
		if len(v.sessions[ctx]) == 0 {
			delete(v.sessions, ctx)
		}
		v.mu.Unlock()
	}
}

func (v *Validator) DelByEmail(email string) (err error) {
	var pending map[*session]struct{}
	v.mu.Lock()
	if user := v.GetByEmail(email); user != nil {
		a := user.Account.(*MemoryAccount)
		auth := a.Auth
		v.byEmail.Delete(email)
		v.users.Delete(auth)
		if id, err := uuid.Parse(auth); err == nil {
			id[6] = 0
			id[7] = 0
			v.ids.Delete(id)
		}
		a.Cancel()
		pending = v.sessions[a.Ctx]
		delete(v.sessions, a.Ctx)
	}
	v.mu.Unlock()
	// Close may synchronously trigger cleanup. Never hold mu here.
	for item := range pending {
		item.stop()
	}
	return
}

func (v *Validator) Get(auth string) (user *protocol.MemoryUser) {
	if id, err := uuid.Parse(auth); err == nil {
		if user = v.GetByID(id); user != nil {
			VR := net.PortFromBytes(id[6:8])
			orig := user.Account.(*MemoryAccount)
			if orig.VR != VR {
				user = &protocol.MemoryUser{
					Email: user.Email,
					Level: user.Level,
					Account: &MemoryAccount{
						Auth:   auth,
						VR:     VR,
						Ctx:    orig.Ctx,
						Cancel: orig.Cancel,
					},
				}
			}
		}
		return
	}
	if value, ok := v.users.Load(auth); ok {
		user = value
	}
	return
}

func (v *Validator) GetByID(id uuid.UUID) (user *protocol.MemoryUser) {
	id[6] = 0
	id[7] = 0
	if value, ok := v.ids.Load(id); ok {
		user = value
	}
	return
}

func (v *Validator) GetByEmail(email string) (user *protocol.MemoryUser) {
	if email != "" {
		user, _ = v.byEmail.Load(email)
		return
	}
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		if value.Email == email {
			user = value
			return false
		}
		return true
	})
	return
}

func (v *Validator) GetAll() (users []*protocol.MemoryUser) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		users = append(users, value)
		return true
	})
	return
}

func (v *Validator) GetCount() (count int64) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		count++
		return true
	})
	return
}

func (v *Validator) NotEmpty() (not_empty bool) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		not_empty = true
		return false
	})
	return
}
