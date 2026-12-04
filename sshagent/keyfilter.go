package sshagent

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// keyFilterState is the on-disk format: fingerprints (MD5 over the wire
// public key blob, plain hex) of keys hidden from clients.
type keyFilterState struct {
	Disabled []string `json:"disabled"`
}

// KeyFilter gates which keys the agent exposes to SSH clients. A disabled
// key is excluded from List() and refuses to sign: from the client's point
// of view the key does not exist. This keeps servers with MaxAuthTries
// (default 6) from rejecting the connection with "Too many authentication
// failures" when the store holds many keys.
//
// The state persists in a per-user JSON file and survives restarts; keys
// absent from the set are enabled, so newly added keys appear checked.
type KeyFilter struct {
	mu       sync.Mutex
	path     string
	disabled map[string]bool
}

// DefaultKeyFilterPath returns the per-user state file location:
// %LocalAppData%\WinCryptSSHAgent\disabled-keys.json.
func DefaultKeyFilterPath() string {
	base, err := os.UserCacheDir()
	if err != nil {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, "WinCryptSSHAgent", "disabled-keys.json")
}

// NewKeyFilter loads the state file. A missing file is not an error:
// everything starts enabled.
func NewKeyFilter(path string) (*KeyFilter, error) {
	f := &KeyFilter{
		path:     path,
		disabled: make(map[string]bool),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return f, nil
		}
		return nil, err
	}
	var st keyFilterState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, fp := range st.Disabled {
		f.disabled[fp] = true
	}
	return f, nil
}

// keyFingerprint identifies a key by its wire blob. A certificate and the
// plain key behind it are different blobs and get independent checkboxes.
func keyFingerprint(blob []byte) string {
	sum := md5.Sum(blob)
	return hex.EncodeToString(sum[:])
}

// Enabled reports whether the key must be served. Absent = enabled.
// A nil filter means "everything enabled".
func (f *KeyFilter) Enabled(blob []byte) bool {
	if f == nil {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.disabled[keyFingerprint(blob)]
}

// SetEnabled persists the new state immediately. A nil filter is a no-op
// (filter failed to load: everything stays enabled).
func (f *KeyFilter) SetEnabled(blob []byte, enabled bool) error {
	if f == nil {
		return nil
	}
	fp := keyFingerprint(blob)
	f.mu.Lock()
	defer f.mu.Unlock()
	if enabled {
		delete(f.disabled, fp)
	} else {
		f.disabled[fp] = true
	}
	return f.saveLocked()
}

// saveLocked writes the state atomically (temp file + rename); the caller
// must hold f.mu.
func (f *KeyFilter) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0700); err != nil {
		return err
	}
	st := keyFilterState{}
	for fp := range f.disabled {
		st.Disabled = append(st.Disabled, fp)
	}
	data, err := json.MarshalIndent(&st, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// errKeyNotFound mirrors "the agent doesn't have this key": agent.ServeAgent
// maps any sign error to SSH_AGENT_FAILURE, so the client sees the same
// answer it would get for a key that was never listed.
var errKeyNotFound = errors.New("agent: key not found")

// filterAgent wraps the final agent composition and hides disabled keys
// from clients (see KeyFilter). It implements agent.ExtendedAgent and
// forwards the session-bind@openssh.com extension like WrappedAgent does.
type filterAgent struct {
	inner  agent.Agent
	filter *KeyFilter
}

// NewKeyFilterAgent makes inner serve only the keys f keeps enabled.
func NewKeyFilterAgent(inner agent.Agent, f *KeyFilter) agent.Agent {
	return &filterAgent{inner: inner, filter: f}
}

func (a *filterAgent) List() ([]*agent.Key, error) {
	keys, err := a.inner.List()
	if err != nil {
		return nil, err
	}
	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		if a.filter.Enabled(k.Blob) {
			out = append(out, k)
		}
	}
	return out, nil
}

// signEnabled treats a disabled key as absent: the sign request fails with
// ErrKeyNotFound without ever reaching the backend agents.
func (a *filterAgent) signEnabled(key ssh.PublicKey) bool {
	return a.filter.Enabled(key.Marshal())
}

func (a *filterAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if !a.signEnabled(key) {
		return nil, errKeyNotFound
	}
	return a.inner.Sign(key, data)
}

func (a *filterAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !a.signEnabled(key) {
		return nil, errKeyNotFound
	}
	if ea, ok := a.inner.(agent.ExtendedAgent); ok {
		return ea.SignWithFlags(key, data, flags)
	}
	return a.inner.Sign(key, data)
}

func (a *filterAgent) Add(key agent.AddedKey) error {
	return a.inner.Add(key)
}

func (a *filterAgent) Remove(key ssh.PublicKey) error {
	return a.inner.Remove(key)
}

func (a *filterAgent) RemoveAll() error {
	return a.inner.RemoveAll()
}

func (a *filterAgent) Lock(passphrase []byte) error {
	return a.inner.Lock(passphrase)
}

func (a *filterAgent) Unlock(passphrase []byte) error {
	return a.inner.Unlock(passphrase)
}

func (a *filterAgent) Signers() ([]ssh.Signer, error) {
	return a.inner.Signers()
}

func (a *filterAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if ea, ok := a.inner.(agent.ExtendedAgent); ok {
		return ea.Extension(extensionType, contents)
	}
	return nil, agent.ErrExtensionUnsupported
}
