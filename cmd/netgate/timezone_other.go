//go:build !darwin

package main

import (
	"context"
	"netgate/internal/config"
)

type zoneController struct{}

func newZoneController() *zoneController                            { return &zoneController{} }
func (*zoneController) observe(*app, config.TimezoneConfig, string) {}
func (*zoneController) repair(*app, config.TimezoneConfig)          {}
func (*app) setupZoneGate()                                         {}
func (*app) watchSystemZone(context.Context)                        {}

func (*app) watchRouteChanges(context.Context) {}
