//go:build !windows

package sysproxy

import "errors"

type Manager struct{}

func NewManager(_ string) *Manager { return &Manager{} }
func (m *Manager) IsActive() bool  { return false }
func (m *Manager) Enable(_ string) error {
	return errors.New("automatic system proxy is only supported on Windows")
}
func (m *Manager) Disable() error         { return nil }
func (m *Manager) RestoreIfActive() error { return nil }
