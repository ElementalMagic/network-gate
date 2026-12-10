//go:build !darwin

package main

import "netgate/internal/config"

type zoneController struct{}

func newZoneController() *zoneController                            { return &zoneController{} }
func (*zoneController) observe(*app, config.TimezoneConfig, string) {}
