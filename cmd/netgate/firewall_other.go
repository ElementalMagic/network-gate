//go:build !darwin && !windows

package main

import "netgate/internal/backend"

func newFirewall(a *app) ([]backend.Backend, func(), error) { return nil, nil, errNoFirewall }

func shareWithAdmins(string) {}
